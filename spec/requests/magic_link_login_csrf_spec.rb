require 'rails_helper'

# Probe controller used only by this spec. It records writes against whoever
# the request authenticates as, which is the outcome a login-CSRF fix must prevent.
class BookingsController < ApplicationController
  before_action :authenticate_user!

  def show
    booking = Booking.find(params[:id])
    if booking.user_id == current_user.id
      render plain: booking.work_description
    else
      head :forbidden
    end
  end

  def create
    booking = Booking.create!(user: current_user, work_description: params[:work_description])
    render plain: booking.user_id.to_s, status: :created
  end
end

RSpec.describe 'magic link login CSRF', type: :request do
  # Documented host setup: the engine inserts the redirect middleware itself,
  # and the app enables the strategy for the user scope.
  before(:all) do
    Rails.application.routes.append do
      resources :bookings, only: [:create, :show]
    end
    Rails.application.reload_routes!

    strategies = Devise.warden_config.default_strategies(scope: :user)
    strategies.unshift(:magic_token_authentication) unless strategies.include?(:magic_token_authentication)
  end

  after(:all) do
    Devise.warden_config.default_strategies(scope: :user).delete(:magic_token_authentication)
    Rails.application.reload_routes!
  end

  let(:attacker) { create(:user) }
  let(:attacker_note) { "attacker-private-booking-#{attacker.id}" }
  let!(:attacker_booking) { Booking.create!(user: attacker, work_description: attacker_note) }
  let(:victim_details) { "victim-entered-booking-#{SecureRandom.hex(8)}" }

  before do
    MagicLinks::MagicLinksHelper.add_template(
      name: :login_csrf_probe,
      pattern: '/mlcsrf/:token',
      action_scope: { 'bookings' => %w[create show] },
      strength: :strong
    )
  end

  def magic_link_path
    MagicLinks::MagicLinksHelper.magic_link_for(
      attacker,
      :login_csrf_probe,
      "/bookings/#{attacker_booking.id}"
    )
  end

  def cross_site_navigation_headers
    {
      'Referer' => 'http://attacker.example/redirect',
      'Sec-Fetch-Site' => 'cross-site',
      'Sec-Fetch-Mode' => 'navigate',
      'Sec-Fetch-Dest' => 'document'
    }
  end

  def open_magic_link_as_cross_site_get
    get magic_link_path, headers: cross_site_navigation_headers
  end

  def open_magic_link_as_cross_site_post
    post magic_link_path, headers: cross_site_navigation_headers.merge(
      'Origin' => 'http://attacker.example',
      'Sec-Fetch-Mode' => 'navigate',
      'Sec-Fetch-Dest' => 'document'
    )
  end

  shared_examples 'does not sign the browser in as the magic link account' do
    it 'does not reveal the link account records on a later request' do
      open_magic_link

      get "/bookings/#{attacker_booking.id}"

      expect(response.body).not_to include(attacker_note)
    end

    it 'does not store a later submission on the link account' do
      open_magic_link

      expect {
        post '/bookings', params: { work_description: victim_details }
      }.not_to change { Booking.where(user_id: attacker.id, work_description: victim_details).count }
    end
  end

  describe 'a cross-site top-level GET of a magic link' do
    let(:open_magic_link) { open_magic_link_as_cross_site_get }

    include_examples 'does not sign the browser in as the magic link account'
  end

  describe 'a cross-site POST of a magic link' do
    let(:open_magic_link) { open_magic_link_as_cross_site_post }

    include_examples 'does not sign the browser in as the magic link account'
  end
end
