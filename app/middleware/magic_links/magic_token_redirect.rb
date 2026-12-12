module MagicLinks
  class MagicTokenRedirect
    def initialize(app)
      @app = app
    end

    def call(env)
      Handler.new(env).handle || app.call(env)
    end

    private

    attr_reader :app

    class Handler
      CONFIRMATION_COOKIE = 'magic_links_confirmation'
      CONFIRMATION_PARAM = 'magic_links_confirmation'
      CROSS_SITE_FETCH_SITES = %w[cross-site same-site].freeze

      def initialize(env)
        @request = ActionDispatch::Request.new(env)
      end

      def handle
        return unless redirect_request?
        return root unless magic_token.present?
        # Signing in on the request that carries the token would let any page
        # navigate a visitor into the link owner's account, so only a
        # same-origin confirmation POST issued from our own page may do so.
        return confirmation_page unless request.post? && confirmed?

        cookies.delete(CONFIRMATION_COOKIE, path: path)
        cookies.signed[magic_token_key] = magic_token.token if scope
        respond_with_redirect magic_token.target_path
      end

      def root
        respond_with_redirect '/', 'to the home page (token not found)'
      end

      attr_reader :request

      def path
        request.path
      end

      def redirect_request?
        MagicLinksHelper.match?(path)
      end

      def magic_token
        return unless token

        @magic_token ||= MagicToken.find_by(token: token)
      end

      def token
        @token ||= MagicLinksHelper.token_for(path)
      end

      def scope
        magic_token&.scope
      end

      private

      def respond_with(status, headers, body)
        ActionDispatch::Response.new(status, headers, body).to_a
      end

      def respond_with_redirect(path, path_desc = '')
        body = %(You are being redirected <a href="#{path}">#{path_desc.present? ? path_desc : path}</a>)
        ActionDispatch::Response.new(302, {'Location' => path}, body).to_a
      end

      def magic_token_key
        "#{scope}_magic_token"
      end

      def confirmed?
        return false if cross_site_request?

        expected = cookies.signed[CONFIRMATION_COOKIE]
        submitted = submitted_confirmation
        return false unless expected.is_a?(String) && submitted.is_a?(String) && submitted.present?

        ActiveSupport::SecurityUtils.secure_compare(expected, confirmation_value(submitted))
      end

      def cross_site_request?
        CROSS_SITE_FETCH_SITES.include?(request.headers['Sec-Fetch-Site'])
      end

      def submitted_confirmation
        request.POST[CONFIRMATION_PARAM]
      rescue ActionController::BadRequest
        nil
      end

      def confirmation_value(nonce)
        "#{token}:#{nonce}"
      end

      def confirmation_page
        nonce = SecureRandom.urlsafe_base64(32)
        cookies.signed[CONFIRMATION_COOKIE] = {
          value: confirmation_value(nonce),
          path: path,
          httponly: true,
          secure: request.ssl?,
          same_site: :strict
        }
        respond_with(200, confirmation_headers, [confirmation_body(nonce)])
      end

      def confirmation_headers
        {
          'Content-Type' => 'text/html; charset=utf-8',
          'Cache-Control' => 'no-store',
          'X-Frame-Options' => 'DENY',
          'Content-Security-Policy' => "frame-ancestors 'none'",
          'Referrer-Policy' => 'no-referrer'
        }
      end

      def confirmation_body(nonce)
        action = ERB::Util.html_escape(path)
        <<~HTML
          <!DOCTYPE html>
          <html>
            <head><meta charset="utf-8"><title>Continue</title></head>
            <body>
              <form method="post" action="#{action}">
                <input type="hidden" name="#{CONFIRMATION_PARAM}" value="#{ERB::Util.html_escape(nonce)}">
                <button type="submit">Continue</button>
              </form>
            </body>
          </html>
        HTML
      end

      def cookies
        request.cookie_jar
      end
    end
  end
end
