ENV['SECRET_KEY_BASE'] ||= 'test-secret-key-base'

require 'rails_helper'

# Scoped actions the magic token authorizes. Authentication is Devise's
# authenticate_user!, so a still-valid magic token signs the caller in as the
# token's user and these actions render that user's id.
class BookingsController < ApplicationController
  before_action :authenticate_user!

  def show
    render plain: authenticated_marker
  end

  def edit
    render plain: authenticated_marker
  end

  def update
    render plain: authenticated_marker
  end

  private

  def authenticated_marker
    "authenticated-user-#{current_user.id}"
  end
end

class CustomersController < ApplicationController
  before_action :authenticate_user!

  def dashboard
    render plain: "authenticated-user-#{current_user.id}"
  end
end

# Documents the integration the gem's README requires: the magic-token strategy
# runs ahead of Devise's defaults. The engine already inserts the redirect
# middleware. These examples fail while a magic token still authorizes its
# actions after the user's password has changed.
RSpec.describe 'magic token access after a password change', type: :request do
  before(:all) do
    strategies = Devise.warden_config.default_strategies(scope: :user)
    strategies.unshift(:magic_token_authentication) unless strategies.include?(:magic_token_authentication)

    routes = Rails.application.routes
    routes.disable_clear_and_finalize = true
    routes.draw do
      get '/bookings/:id', to: 'bookings#show'
      get '/bookings/:id/edit', to: 'bookings#edit'
      patch '/bookings/:id', to: 'bookings#update'
      get '/customers/dashboard', to: 'customers#dashboard'
    end
    routes.disable_clear_and_finalize = false

    MagicLinks::MagicLinksHelper.add_template(
      name: :booking_access,
      pattern: '/bk/:token',
      action_scope: { 'bookings' => %w[show edit update] },
      strength: :moderate
    )
    MagicLinks::MagicLinksHelper.add_template(
      name: :customer_dashboard,
      pattern: '/cd/:token',
      action_scope: { 'customers' => ['dashboard'] },
      strength: :moderate,
      expiry: 7.days
    )
  end

  let(:original_password) { 'password' }
  let(:replacement_password) { 'replacement-password' }

  def marker(user)
    "authenticated-user-#{user.id}"
  end

  def issue_link(user, template_name, path)
    MagicLinks::MagicLinksHelper.magic_link_for(user, template_name, path)
  end

  def token_for_link(link)
    MagicLinks::MagicToken.find_by!(token: link.split('/').last)
  end

  def location_path(session)
    raw = session.response.headers['Location'].to_s
    return '' if raw.empty?

    raw.start_with?('http') ? URI(raw).path : raw
  end

  # Opens the magic link the way a browser does: the redirect middleware
  # stores the token cookie, then the follow-up request hits the scoped action.
  def redeem(session, link)
    session.get(link)
    path = location_path(session)
    session.follow_redirect! if session.response.redirect? && path.present? && path != '/'
    session
  end

  def expect_link_grants(link, user)
    session = redeem(open_session, link)
    expect(session.response).to have_http_status(:ok)
    expect(session.response.body).to eq(marker(user))
    session
  end

  def expect_link_denies(link, user)
    session = redeem(open_session, link)
    expect(session.response).not_to have_http_status(:ok)
    expect(session.response.body).not_to include(marker(user))
  end

  def expect_cookie_grants(session, path, user)
    session.get(path)
    expect(session.response).to have_http_status(:ok)
    expect(session.response.body).to eq(marker(user))
  end

  def expect_cookie_denies(session, path, user)
    session.get(path)
    expect(session.response).not_to have_http_status(:ok)
    expect(session.response.body).not_to include(marker(user))
  end

  def sign_in_with_password(session, user, password)
    session.post('/users/sign_in', params: { user: { email: user.email, password: password } })
    expect(session.response.status).to eq(302)
    expect(location_path(session)).to eq('/')
  end

  def change_password(user, current_password:, password:, password_confirmation:)
    session = open_session
    sign_in_with_password(session, user, current_password)
    session.put('/users', params: {
      user: {
        current_password: current_password,
        password: password,
        password_confirmation: password_confirmation
      }
    })
    session
  end

  def request_reset(user)
    session = open_session
    session.post('/users/password', params: { user: { email: user.email } })
    mail = ActionMailer::Base.deliveries.last
    href = CGI.unescapeHTML(mail.body.encoded[/href="([^"]+)"/, 1])
    token = Rack::Utils.parse_query(URI(href).query)['reset_password_token']
    [session, token]
  end

  def submit_reset(session, token, password, password_confirmation)
    session.put('/users/password', params: {
      user: {
        reset_password_token: token,
        password: password,
        password_confirmation: password_confirmation
      }
    })
  end

  describe 'a successful password change' do
    it 'stops every previously issued magic token, including ones with no expiry and ones already stored in a cookie' do
      user = create(:user, password: original_password)
      other_user = create(:user, password: original_password)
      indefinite_link = issue_link(user, :booking_access, '/bookings/1')
      expiring_link = issue_link(user, :customer_dashboard, '/customers/dashboard')
      other_link = issue_link(other_user, :booking_access, '/bookings/2')

      expect(token_for_link(indefinite_link).expires_at).to be_nil
      expect(token_for_link(expiring_link).expires_at).to be > Time.current

      indefinite_browser = expect_link_grants(indefinite_link, user)
      expect_cookie_grants(indefinite_browser, '/bookings/1/edit', user)
      expect_cookie_grants(indefinite_browser, '/bookings/1', user)
      indefinite_browser.patch('/bookings/1')
      expect(indefinite_browser.response).to have_http_status(:ok)
      expect(indefinite_browser.response.body).to eq(marker(user))

      expiring_browser = expect_link_grants(expiring_link, user)
      expect_link_grants(other_link, other_user)

      change_password(
        user,
        current_password: original_password,
        password: replacement_password,
        password_confirmation: replacement_password
      )
      expect(user.reload.valid_password?(replacement_password)).to eq(true)
      expect(user.valid_password?(original_password)).to eq(false)

      expect_cookie_denies(indefinite_browser, '/bookings/1', user)
      expect_cookie_denies(indefinite_browser, '/bookings/1/edit', user)
      indefinite_browser.patch('/bookings/1')
      expect(indefinite_browser.response).not_to have_http_status(:ok)
      expect(indefinite_browser.response.body).not_to include(marker(user))
      expect_cookie_denies(expiring_browser, '/customers/dashboard', user)

      expect_link_denies(indefinite_link, user)
      expect_link_denies(expiring_link, user)
      expect_link_grants(other_link, other_user)
    end

    it 'stops magic tokens when the password is saved on the user record' do
      user = create(:user, password: original_password)
      link = issue_link(user, :booking_access, '/bookings/1')
      browser = expect_link_grants(link, user)

      user.update!(password: replacement_password, password_confirmation: replacement_password)
      expect(user.reload.valid_password?(replacement_password)).to eq(true)

      expect_cookie_denies(browser, '/bookings/1', user)
      expect_cookie_denies(browser, '/bookings/1/edit', user)
      browser.patch('/bookings/1')
      expect(browser.response).not_to have_http_status(:ok)
      expect_link_denies(link, user)
    end
  end

  describe 'a successful password reset' do
    it 'stops every previously issued magic token after the reset form is submitted' do
      user = create(:user, password: original_password)
      other_user = create(:user, password: original_password)
      indefinite_link = issue_link(user, :booking_access, '/bookings/1')
      expiring_link = issue_link(user, :customer_dashboard, '/customers/dashboard')
      other_link = issue_link(other_user, :booking_access, '/bookings/2')

      expect(token_for_link(indefinite_link).expires_at).to be_nil
      indefinite_browser = expect_link_grants(indefinite_link, user)
      expect_cookie_grants(indefinite_browser, '/bookings/1/edit', user)
      expiring_browser = expect_link_grants(expiring_link, user)

      ActionMailer::Base.deliveries.clear
      session, token = request_reset(user)
      submit_reset(session, token, replacement_password, replacement_password)
      expect(user.reload.valid_password?(replacement_password)).to eq(true)
      expect(user.valid_password?(original_password)).to eq(false)

      expect_cookie_denies(indefinite_browser, '/bookings/1', user)
      expect_cookie_denies(indefinite_browser, '/bookings/1/edit', user)
      indefinite_browser.patch('/bookings/1')
      expect(indefinite_browser.response).not_to have_http_status(:ok)
      expect(indefinite_browser.response.body).not_to include(marker(user))
      expect_cookie_denies(expiring_browser, '/customers/dashboard', user)
      expect_link_denies(indefinite_link, user)
      expect_link_denies(expiring_link, user)
      expect_link_grants(other_link, other_user)
    end
  end

  describe 'a refused password change' do
    it 'leaves magic tokens usable when the current password is wrong' do
      user = create(:user, password: original_password)
      link = issue_link(user, :booking_access, '/bookings/1')
      browser = expect_link_grants(link, user)

      session = open_session
      sign_in_with_password(session, user, original_password)
      session.put('/users', params: {
        user: {
          current_password: 'not-the-current-password',
          password: replacement_password,
          password_confirmation: replacement_password
        }
      })

      expect(user.reload.valid_password?(original_password)).to eq(true)
      expect(user.valid_password?(replacement_password)).to eq(false)
      expect_cookie_grants(browser, '/bookings/1', user)
      expect_cookie_grants(browser, '/bookings/1/edit', user)
      browser.patch('/bookings/1')
      expect(browser.response).to have_http_status(:ok)
      expect_link_grants(link, user)
    end

    it 'leaves magic tokens usable when the account is updated without a new password' do
      user = create(:user, password: original_password)
      link = issue_link(user, :booking_access, '/bookings/1')
      browser = expect_link_grants(link, user)
      updated_email = "renamed-#{user.id}@example.com"

      session = open_session
      sign_in_with_password(session, user, original_password)
      session.put('/users', params: {
        user: {
          email: updated_email,
          current_password: original_password
        }
      })

      expect(user.reload.email).to eq(updated_email)
      expect(user.valid_password?(original_password)).to eq(true)
      expect_cookie_grants(browser, '/bookings/1', user)
      expect_link_grants(link, user)
    end
  end

  describe 'a refused password reset' do
    it 'leaves magic tokens usable when the reset token is not the one that was issued' do
      user = create(:user, password: original_password)
      link = issue_link(user, :booking_access, '/bookings/1')
      browser = expect_link_grants(link, user)

      ActionMailer::Base.deliveries.clear
      session, = request_reset(user)
      submit_reset(session, 'invalid-reset-token', replacement_password, replacement_password)

      expect(user.reload.valid_password?(original_password)).to eq(true)
      expect(user.valid_password?(replacement_password)).to eq(false)
      expect_cookie_grants(browser, '/bookings/1', user)
      expect_link_grants(link, user)
    end

    it 'leaves magic tokens usable when the new password does not match its confirmation' do
      user = create(:user, password: original_password)
      link = issue_link(user, :customer_dashboard, '/customers/dashboard')
      browser = expect_link_grants(link, user)

      ActionMailer::Base.deliveries.clear
      session, token = request_reset(user)
      submit_reset(session, token, replacement_password, 'different-confirmation')

      expect(user.reload.valid_password?(original_password)).to eq(true)
      expect(user.valid_password?(replacement_password)).to eq(false)
      expect_cookie_grants(browser, '/customers/dashboard', user)
      expect_link_grants(link, user)
    end
  end
end
