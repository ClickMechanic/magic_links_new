require 'rails_helper'
require 'uri'

# Absolute times such as 1.week.from_now are a supported expiry input on the
# model builder, on expire_in, on a template, and on the link helpers. A link
# created with that expiry must stop authenticating once that time has passed.
RSpec.describe 'magic link absolute expiry', type: :request do
  let(:user) { create(:user) }
  let(:target_path) { "/bookings/#{user.id}" }
  let(:action_scope) { { 'bookings' => ['show'] } }
  let!(:intended_expiry) { 1.week.from_now }
  let(:template_name) { :absolute_expiry }
  let(:helper) { Object.new.extend(MagicLinks::MagicLinksHelper) }

  prepend_before { travel_to Time.zone.local(2026, 6, 1, 12, 0, 0) }
  after { travel_back }

  before do
    enable_magic_token_sign_in!
    ensure_protected_booking_route!
  end

  shared_examples 'an absolute expiry' do
    it 'signs the user in to an allowed action before the absolute expiry' do
      travel_to(intended_expiry - 1.minute)
      open_magic_link
      expect(response).to have_http_status(:ok)
      expect(response.body).to eq(user.email)
    end

    it 'does not sign the user in to that action after the absolute expiry' do
      travel_to(intended_expiry + 1.minute)
      open_magic_link
      expect(response.body).not_to eq(user.email)
    end
  end

  context 'when MagicToken.for is given an absolute expiry' do
    let!(:link_path) do
      register_template
      token = MagicLinks::MagicToken.for(
        authenticatable: user,
        target_path: target_path,
        action_scope: action_scope,
        strength: :mild,
        expiry: intended_expiry
      )
      "/ml/#{token.token}"
    end

    include_examples 'an absolute expiry'
  end

  context 'when expire_in is given an absolute expiry' do
    let!(:link_path) do
      register_template
      token = MagicLinks::MagicToken.for(
        authenticatable: user,
        target_path: target_path,
        action_scope: action_scope,
        strength: :moderate
      )
      token.expire_in(intended_expiry)
      "/ml/#{token.token}"
    end

    include_examples 'an absolute expiry'
  end

  context 'when magic_link_for is given an absolute expiry' do
    let!(:link_path) do
      register_template
      helper.magic_link_for(user, template_name, target_path, intended_expiry)
    end

    include_examples 'an absolute expiry'
  end

  context 'when a template expiry is an absolute time' do
    let!(:link_path) do
      register_template(expiry: intended_expiry)
      helper.magic_link_for(user, template_name, target_path)
    end

    include_examples 'an absolute expiry'
  end

  context 'when magic_url_for is given an absolute expiry' do
    let!(:link_path) do
      register_template
      url = helper.magic_url_for(user, template_name, target_path, intended_expiry)
      URI.parse(url).path
    end

    include_examples 'an absolute expiry'
  end

  def open_magic_link
    get link_path
    return unless response.redirect?

    follow_redirect! if URI.parse(response.location).path == target_path
  end

  def register_template(expiry: nil)
    MagicLinks::MagicLinksHelper.add_template(
      name: template_name,
      pattern: '/ml/:token',
      action_scope: action_scope,
      strength: :mild,
      expiry: expiry
    )
  end

  def enable_magic_token_sign_in!
    strategies = Devise.warden_config.default_strategies(scope: :user)
    return if strategies.include?(:magic_token_authentication)

    strategies.unshift(:magic_token_authentication)
  end

  def ensure_protected_booking_route!
    return if defined?(::BookingsController)

    Object.const_set(:BookingsController, Class.new(ApplicationController) do
      before_action :authenticate_user!

      def show
        render plain: current_user.email
      end
    end)

    Rails.application.routes.disable_clear_and_finalize = true
    Rails.application.routes.draw do
      get '/bookings/:id', to: 'bookings#show'
    end
  end
end
