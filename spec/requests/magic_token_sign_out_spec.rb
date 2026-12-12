# frozen_string_literal: true

require 'rails_helper'

# Host applications enable this strategy in the documented Devise setup.
# These examples drive that setup through the redirect middleware, the
# magic-token strategy, and Devise's sign-out endpoints. They expect sign-out
# to end access to every action in the link scope. They fail while the signed
# scope cookie still authenticates those actions after sign-out.

module Orders
  class TrackingController < ApplicationController
    before_action :authenticate_user!

    def show
      render plain: "show:#{current_user.id}"
    end

    def edit
      render plain: "edit:#{current_user.id}"
    end
  end
end

class CustomersController < ApplicationController
  before_action :authenticate_user!

  def dashboard
    render plain: "dashboard:#{current_user.id}"
  end

  # An in-scope action that signs out and then reads current_user again.
  def leave
    sign_out(:user)
    if current_user
      render plain: "authenticated:#{current_user.id}"
    else
      render plain: 'unauthenticated', status: :unauthorized
    end
  end
end

class AccountSecretsController < ApplicationController
  before_action :authenticate_user!

  def show
    render plain: "secret:#{current_user.id}"
  end
end

class HomeController < ApplicationController
  def index
    render plain: 'home'
  end
end

RSpec.describe 'Magic-link sign-out', type: :request do
  # README template: order tracking and the customer dashboard.
  let(:action_scope) do
    {
      'orders/tracking' => [:show, :edit],
      'customers' => [:dashboard, :leave]
    }
  end
  let(:user) { create(:user) }
  let(:magic_token) do
    MagicLinks::MagicToken.for(
      authenticatable: user,
      target_path: '/orders/1/tracking',
      action_scope: action_scope,
      strength: :moderate
    )
  end

  before(:all) do
    @original_user_strategies = Devise.warden_config.default_strategies(scope: :user).dup
    unless @original_user_strategies.include?(:magic_token_authentication)
      Devise.warden_config.default_strategies(
        [:magic_token_authentication, *@original_user_strategies],
        scope: :user
      )
    end

    Rails.application.routes.draw do
      devise_for :users
      mount MagicLinks::Engine => '/magic_links'
      root to: 'home#index'
      get '/orders/:id/tracking', to: 'orders/tracking#show'
      get '/orders/:id/tracking/edit', to: 'orders/tracking#edit'
      get '/customers/dashboard', to: 'customers#dashboard'
      get '/customers/leave', to: 'customers#leave'
      get '/account/secret', to: 'account_secrets#show'
    end
  end

  after(:all) do
    Devise.warden_config.default_strategies(@original_user_strategies, scope: :user)
    Rails.application.reload_routes!
  end

  before do
    MagicLinks::MagicLinksHelper.add_template(
      name: :order_tracking,
      pattern: '/ot/:token',
      action_scope: action_scope,
      strength: :moderate
    )
  end

  after do
    MagicLinks::MagicLinksHelper.send(:_templates).delete(:order_tracking)
  end

  def open_magic_link
    get "/ot/#{magic_token.token}"
    expect(response).to have_http_status(:found)
    expect(response.headers['Location']).to eq(magic_token.target_path)
    expect(magic_token.expires_at).to be_nil
  end

  def expect_scoped_access
    get '/orders/1/tracking'
    expect(response).to have_http_status(:ok)
    expect(response.body).to eq("show:#{user.id}")

    get '/orders/1/tracking/edit'
    expect(response).to have_http_status(:ok)
    expect(response.body).to eq("edit:#{user.id}")

    get '/customers/dashboard'
    expect(response).to have_http_status(:ok)
    expect(response.body).to eq("dashboard:#{user.id}")
  end

  def expect_no_scoped_access
    ['/orders/1/tracking', '/orders/1/tracking/edit', '/customers/dashboard'].each do |path|
      get path
      expect(response).to redirect_to(new_user_session_path)
    end
  end

  def expect_no_session_access
    get '/account/secret'
    expect(response).to redirect_to(new_user_session_path)
  end

  describe 'a magic link created without an expiry' do
    it 'stops authenticating scoped actions after Devise signs out all scopes' do
      open_magic_link
      expect_scoped_access
      expect_no_session_access

      delete destroy_user_session_path

      expect(response).to have_http_status(:found)
      expect_no_scoped_access

      travel 1.year do
        expect_no_scoped_access
      end
    end

    it 'stops authenticating scoped actions when sign_out_all_scopes is disabled' do
      original = Devise.sign_out_all_scopes
      Devise.sign_out_all_scopes = false

      open_magic_link
      expect_scoped_access

      delete destroy_user_session_path

      expect(response).to have_http_status(:found)
      expect_no_scoped_access
    ensure
      Devise.sign_out_all_scopes = original
    end

    it 'does not authenticate the rest of a scoped request that just signed out' do
      open_magic_link
      expect_scoped_access

      get '/customers/leave'

      expect(response).to have_http_status(:unauthorized)
      expect(response.body).to eq('unauthenticated')

      expect_no_scoped_access
    end
  end

  describe 'a password session with remember-me plus a magic link' do
    # Same placeholder the user factory already stores.
    let(:password) { 'password' }
    let(:user) { create(:user, password: password, password_confirmation: password) }

    it 'ends both the Devise session and the magic-link scope access on sign-out' do
      post user_session_path, params: {
        user: { email: user.email, password: password, remember_me: '1' }
      }
      expect(response).to have_http_status(:found)

      get '/account/secret'
      expect(response).to have_http_status(:ok)
      expect(response.body).to eq("secret:#{user.id}")

      open_magic_link
      expect_scoped_access

      delete destroy_user_session_path
      expect(response).to have_http_status(:found)

      expect_no_session_access
      expect_no_scoped_access
    end
  end
end
