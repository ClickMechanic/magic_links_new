require 'rails_helper'
require 'json'
require 'base64'

# Security properties for the magic-link sign-in cookie:
# - Redeeming a link over HTTPS must still sign the user in for every action
#   that token allows, when the browser sends the cookie on a later HTTPS request.
# - A later cleartext request to the same host must not carry a cookie that
#   signs that user in. Rack omits the Secure attribute unless the cookie was
#   stored with secure: true (rack 2.2.26 Rack::Utils.add_cookie_to_header),
#   and a user agent then includes the cookie on http requests.
# - The cookie material a cleartext request would expose must not itself be a
#   bearer token the magic-link lookup accepts. Signed cookies are a base64
#   payload plus a signature, so the payload can be read without the app secret.
RSpec.describe 'magic link sign-in cookie exposure' do
  around do |example|
    saved = MagicLinks::MagicLinksHelper.send(:_templates).dup
    example.run
  ensure
    MagicLinks::MagicLinksHelper.instance_variable_set(:@templates, saved)
  end

  let(:action_scope) do
    { 'orders/tracking': [:show, :edit], customers: :dashboard }
  end
  let(:user) { create(:user) }
  let(:target_path) { '/orders/12345/tracking' }
  let(:host) { 'example.com' }

  let(:magic_link_path) do
    MagicLinks::MagicLinksHelper.add_template(
      name: :order_tracking,
      pattern: '/ot/:token',
      action_scope: action_scope,
      strength: :moderate
    )
    MagicLinks::MagicLinksHelper.magic_link_for(user, :order_tracking, target_path)
  end

  let(:magic_token) { MagicLinks::MagicToken.find_by!(magic_token_authenticatable: user) }

  let(:middleware) { Rails.application }

  def redeem(path, scheme:)
    request = ActionDispatch::TestRequest.create
    request.request_method = 'GET'
    request.path = path
    request.host = host
    request.set_header('rack.url_scheme', scheme)
    request.set_header('HTTPS', scheme == 'https' ? 'on' : 'off')
    request.set_header('SERVER_PORT', scheme == 'https' ? '443' : '80')
    request.set_header('HTTP_HOST', host)
    status, headers, body = middleware.call(request.env)
    body.close if body.respond_to?(:close)
    [status, headers]
  end

  def set_cookie_entries(header)
    header.to_s.split("\n").reject(&:empty?).map do |line|
      parts = line.split(';').map(&:strip)
      pair = parts.shift.to_s
      name, value = pair.split('=', 2)
      attributes = parts.each_with_object({}) do |part, attrs|
        key, attr_value = part.split('=', 2)
        attrs[key.downcase] = attr_value
      end
      {
        name: name,
        value: value.to_s,
        secure: parts.any? { |part| part.split('=', 2).first.casecmp('secure').zero? },
        path: attributes['path']
      }
    end
  end

  # Cookies a user agent would attach to a top-level request.
  # The Secure attribute restricts the cookie to https (RFC 6265 §5.4).
  # SameSite is not treated as a substitute: a missing or Lax policy still
  # sends the cookie on a top-level GET, including one that arrives before a
  # TLS redirect.
  def cookie_header_for(set_cookie_header, scheme:, path:)
    set_cookie_entries(set_cookie_header).select { |cookie|
      next false if scheme != 'https' && cookie[:secure]
      path_matches?(cookie[:path], path)
    }.map { |cookie| "#{cookie[:name]}=#{cookie[:value]}" }.join('; ')
  end

  def path_matches?(cookie_path, request_path)
    cookie_path = '/' if cookie_path.nil? || cookie_path.empty?
    return true if cookie_path == '/'
    return false unless request_path.start_with?(cookie_path)

    cookie_path.end_with?('/') ||
      request_path.length == cookie_path.length ||
      request_path[cookie_path.length] == '/'
  end

  def permitted_actions
    magic_token.action_scope.flat_map do |controller, actions|
      Array(actions).map { |action| [controller.to_s, action.to_s] }
    end
  end

  def authenticated_user(cookie_header, controller, action, path)
    request = ActionDispatch::TestRequest.create
    request.request_method = 'GET'
    request.path = path
    request.host = host
    request.set_header('HTTP_COOKIE', cookie_header) if cookie_header.present?
    request.request_parameters = { controller: controller, action: action }
    strategy = MagicLinks::Strategies::MagicTokenAuthentication.new(request.env, magic_token.scope)
    return nil unless strategy.valid?

    strategy.authenticate!
    strategy.successful? ? strategy.user : nil
  end

  # Strings an observer can recover from cookie bytes without the app secret:
  # the raw value, each '--'-separated segment, and base64/JSON decodes of those.
  def strings_visible_without_secret(cookie_header)
    found = []
    cookie_header.to_s.split(/;\s*/).each do |pair|
      _name, value = pair.split('=', 2)
      next if value.nil?

      collect_visible(Rack::Utils.unescape(value), found)
    end
    found
  end

  def collect_visible(text, found, depth = 0)
    return if text.nil? || depth > 4

    text = text.dup.force_encoding(Encoding::UTF_8)
    return unless text.valid_encoding?

    found << text
    append_json_strings(text, found, depth)

    text.split('--').each do |segment|
      decoded = strict_base64(segment)
      next if decoded.nil?

      collect_visible(decoded, found, depth + 1)
    end
  end

  def append_json_strings(text, found, depth)
    parsed = JSON.parse(text)
  rescue JSON::ParserError
    nil
  else
    case parsed
    when String
      found << parsed
      collect_visible(parsed, found, depth + 1)
    when Hash
      parsed.each_value do |value|
        found << value if value.is_a?(String)
      end
      message = parsed.dig('_rails', 'message')
      if message.is_a?(String)
        decoded = strict_base64(message)
        collect_visible(decoded, found, depth + 1) if decoded
      end
    end
  end

  def strict_base64(segment)
    Base64.strict_decode64(segment)
  rescue ArgumentError
    nil
  end

  def exposes_stored_token?(cookie_header)
    strings_visible_without_secret(cookie_header).any? do |candidate|
      MagicLinks::MagicToken.exists?(token: candidate)
    end
  end

  it 'does not authenticate the magic-link user from a cleartext request after the link is redeemed' do
    status, headers = redeem(magic_link_path, scheme: 'https')
    expect(status).to eq(302)

    set_cookie = headers['Set-Cookie']
    permitted_actions.each do |controller, action|
      path = target_path
      https_cookie = cookie_header_for(set_cookie, scheme: 'https', path: path)
      http_cookie = cookie_header_for(set_cookie, scheme: 'http', path: path)

      expect(authenticated_user(https_cookie, controller, action, path)).to eq(user)
      expect(authenticated_user(http_cookie, controller, action, path)).to be_nil
      expect(exposes_stored_token?(http_cookie)).to be(false)
    end
  end
end
