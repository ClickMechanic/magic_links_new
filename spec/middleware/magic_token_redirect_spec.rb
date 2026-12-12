require 'rails_helper'

describe MagicLinks::MagicTokenRedirect do
  let(:app) { ->(_env) { [200, {'Content-Type' => 'text/plain'}, ['OK']] } }
  let(:magic_token) { create :magic_token }
  let(:pattern) { "/#{('a'..'z').to_a.sample(2).join}/:token" }
  let(:path) { pattern.sub(':token', magic_token.token) }
  let(:request) { Rack::MockRequest.new(subject) }

  before { MagicLinks::MagicLinksHelper.add_template(name: :test, pattern: pattern, action_scope: magic_token.action_scope, strength: :mild) }

  subject { described_class.new(app) }

  context 'when the magic token is present' do
    # The middleware depends on ActionDispatch::Cookies middleware.
    # The following ensures the relevant `action_dispatch` env settings are in place
    # to support calls to ActionDispatch::Request
    let(:request) do
      ActionDispatch::TestRequest.create.tap do |request|
        request.path = path
      end
    end

    let(:confirmation_cookie) { MagicLinks::MagicTokenRedirect::Handler::CONFIRMATION_COOKIE }
    let(:confirmation_param) { MagicLinks::MagicTokenRedirect::Handler::CONFIRMATION_PARAM }

    def nonce_from(body)
      body[/name="#{confirmation_param}" value="([^"]+)"/, 1]
    end

    def confirm_request(nonce:, cookie_nonce: nonce, headers: {})
      ActionDispatch::TestRequest.create.tap do |req|
        req.path = path
        req.request_method = 'POST'
        req.request_parameters = { confirmation_param => nonce }
        req.cookie_jar.signed[confirmation_cookie] = "#{magic_token.token}:#{cookie_nonce}" if cookie_nonce
        headers.each { |name, value| req.headers[name] = value }
      end
    end

    context 'on a GET of the magic link' do
      it 'renders a confirmation form that posts back to the magic link' do
        response = Rack::MockResponse.new(*subject.call(request.env))
        expect(response.status).to eq 200
        expect(response.body).to include(%(<form method="post" action="#{path}">))
        expect(nonce_from(response.body)).to be_present
      end

      it 'forbids framing of the confirmation page' do
        response = Rack::MockResponse.new(*subject.call(request.env))
        expect(response.header['X-Frame-Options']).to eq 'DENY'
        expect(response.header['Content-Security-Policy']).to eq "frame-ancestors 'none'"
      end

      it 'does not set the authentication cookie' do
        Rack::MockResponse.new(*subject.call(request.env))
        expect(request.cookie_jar.signed[:user_magic_token]).to be_nil
      end

      it 'stores the confirmation nonce for this link in a signed cookie' do
        response = Rack::MockResponse.new(*subject.call(request.env))
        expect(request.cookie_jar.signed[confirmation_cookie]).to eq "#{magic_token.token}:#{nonce_from(response.body)}"
      end
    end

    %w[HEAD PUT PATCH DELETE].each do |method|
      context "on a #{method} of the magic link" do
        before { request.request_method = method }

        it 'does not set the authentication cookie' do
          Rack::MockResponse.new(*subject.call(request.env))
          expect(request.cookie_jar.signed[:user_magic_token]).to be_nil
        end
      end
    end

    context 'on a confirmation POST carrying the nonce from its own cookie' do
      let(:request) { confirm_request(nonce: 'nonce-placeholder') }

      it 'redirects to the target path' do
        response = Rack::MockResponse.new(*subject.call(request.env))
        expect(response.status).to eq 302
        expect(response.header['Location']).to eq magic_token.target_path
      end

      it 'sets the token as a signed cookie for the given scope' do
        # the cookie itself is written by ActionDispatch::Cookies middleware
        # which acts on the response after MagicTokenRedirect.
        # Therefore we need only test that our middleware sets the cookie via ActionDispatch
        Rack::MockResponse.new(*subject.call(request.env))
        expect(request.cookie_jar.signed[:user_magic_token]).to eq magic_token.token
      end

      it 'clears the confirmation cookie' do
        Rack::MockResponse.new(*subject.call(request.env))
        expect(request.cookie_jar[confirmation_cookie]).to be_nil
      end

      context 'when the authenticatable target no longer exists' do
        before { magic_token.magic_token_authenticatable.delete }

        it 'does not set an authentication cookie' do
          Rack::MockResponse.new(*subject.call(request.env))
          expect(request.cookie_jar.to_hash.keys).not_to include('user_magic_token')
        end
      end
    end

    shared_examples 'a rejected confirmation' do
      it 'does not set the authentication cookie' do
        Rack::MockResponse.new(*subject.call(request.env))
        expect(request.cookie_jar.signed[:user_magic_token]).to be_nil
      end

      it 'does not redirect' do
        response = Rack::MockResponse.new(*subject.call(request.env))
        expect(response.status).to eq 200
      end
    end

    context 'on a POST without a confirmation cookie' do
      let(:request) { confirm_request(nonce: 'nonce-placeholder', cookie_nonce: nil) }

      include_examples 'a rejected confirmation'
    end

    context 'on a POST whose nonce does not match the confirmation cookie' do
      let(:request) { confirm_request(nonce: 'nonce-placeholder', cookie_nonce: 'other-placeholder') }

      include_examples 'a rejected confirmation'
    end

    context 'on a POST without a nonce' do
      let(:request) { confirm_request(nonce: '', cookie_nonce: '') }

      include_examples 'a rejected confirmation'
    end

    context 'on a POST whose confirmation cookie was issued for another link' do
      let(:request) do
        confirm_request(nonce: 'nonce-placeholder', cookie_nonce: nil).tap do |req|
          req.cookie_jar.signed[confirmation_cookie] = "#{create(:magic_token).token}:nonce-placeholder"
        end
      end

      include_examples 'a rejected confirmation'
    end

    %w[cross-site same-site].each do |fetch_site|
      context "on a #{fetch_site} POST with a matching nonce" do
        let(:request) { confirm_request(nonce: 'nonce-placeholder', headers: { 'Sec-Fetch-Site' => fetch_site }) }

        include_examples 'a rejected confirmation'
      end
    end
  end

  context 'when path is not a magic token' do
    let(:path) { '/test/path' }

    it 'forwards to the next app' do
      response = request.get(path)
      expect(response.status).to eq 200
      expect(response.body).to eq 'OK'
    end
  end

  context 'when the corresponding magic token does not exist' do
    let(:path) { pattern.sub(':token', 'abcd1234') }

    it 'redirects to the home page' do
      response = request.get(path)
      expect(response.status).to eq 302
      expect(response.header['Location']).to eq '/'
    end
  end

  describe MagicLinks::MagicTokenRedirect::Handler do
    let(:env) {
      {
        'PATH_INFO' => path
      }
    }
    let(:handler) { described_class.new(env) }

    subject { handler }

    describe 'path' do
      subject { handler.path }

      it 'matches the path' do
        expect(subject).to eq path
      end
    end

    describe 'token' do
      subject { handler.token }

      it 'matches the token given in the path' do
        expect(subject).to eq magic_token.token
      end

      context 'with an invalid path' do
        let(:path) { '/xyz/cdef1234'}

        it { is_expected.to be_nil }
      end
    end

    describe 'magic_token' do
      subject { handler.magic_token }

      it 'matches the token for the path' do
        expect(subject).to eq magic_token
      end

      context 'with an invalid token' do
        let(:path) { pattern.sub(':token', 'abcd1234') }

        it { is_expected.to be_nil }
      end
    end

    describe 'scope' do
      let(:user) { create :user }

      before do
        magic_token.magic_token_authenticatable = user
        magic_token.save!
      end

      it 'returns the sybmolized name of the authenticatable scope' do
        expect(subject.scope).to be :user
      end
    end
  end
end
