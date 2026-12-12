require 'rails_helper'

# Spec for magic-token storage. These examples fail while the token column
# holds the same bearer the link and the signed cookie present. They pass when
# that column is only a hash of the bearer: the value returned to the host app
# still signs in, and the value read back from the table does not.
RSpec.describe 'magic token credential storage' do
  let(:user) { create(:user) }
  let(:action_scope) { { 'bookings' => %w[show update] } }
  let(:target_path) { '/bookings/123' }
  let(:pattern) { '/ml/:token' }
  let(:cookie_key) { "#{user.model_name.singular}_magic_token" }

  before do
    MagicLinks::MagicLinksHelper.add_template(
      name: :credential_storage,
      pattern: pattern,
      action_scope: action_scope,
      strength: :moderate
    )
  end

  def stored_token_column(record)
    sql = MagicLinks::MagicToken.sanitize_sql_array(
      ['SELECT token FROM magic_links_magic_tokens WHERE id = ?', record.id]
    )
    MagicLinks::MagicToken.connection.select_value(sql)
  end

  def sign_in_via_cookie(cookie_value)
    request = ActionDispatch::TestRequest.create.tap do |req|
      req.request_parameters = { controller: 'bookings', action: 'update' }
      req.cookie_jar.signed[cookie_key] = cookie_value unless cookie_value.nil?
    end
    strategy = MagicLinks::Strategies::MagicTokenAuthentication.new(request.env, user.model_name.singular.to_sym)
    strategy.authenticate! if strategy.valid?
    strategy.successful? ? strategy.user : nil
  end

  def sign_in_via_magic_link(presented_token)
    path = pattern.sub(':token', presented_token.to_s)
    request = ActionDispatch::TestRequest.create.tap { |req| req.path = path }
    MagicLinks::MagicTokenRedirect.new(->(_) { [200, {}, ['OK']] }).call(request.env)
    sign_in_via_cookie(request.cookie_jar.signed[cookie_key])
  end

  shared_examples 'stores a hash instead of the bearer' do
    it 'signs in with the bearer and refuses the value stored in the token column' do
      aggregate_failures do
        expect(sign_in_via_magic_link(bearer)).to eq(user)
        expect(sign_in_via_cookie(bearer)).to eq(user)

        expect(sign_in_via_magic_link(stored_token_column(record))).to be_nil
        expect(sign_in_via_cookie(stored_token_column(record))).to be_nil
        expect(sign_in_via_magic_link('a' * 24)).to be_nil
        expect(sign_in_via_cookie('a' * 24)).to be_nil
      end
    end
  end

  describe 'MagicLinks::MagicToken.for' do
    %i[mild moderate strong].each do |strength|
      context "with strength #{strength}" do
        let(:record) do
          MagicLinks::MagicToken.for(
            authenticatable: user,
            target_path: target_path,
            action_scope: action_scope,
            strength: strength,
            expiry: 1.hour
          )
        end
        let(:bearer) { record.token }

        include_examples 'stores a hash instead of the bearer'
      end
    end
  end

  describe 'strength constructors' do
    %i[mild moderate strong].each do |strength|
      context ".#{strength}" do
        let(:record) { MagicLinks::MagicToken.public_send(strength, user, target_path, action_scope) }
        let(:bearer) { record.token }

        include_examples 'stores a hash instead of the bearer'
      end
    end
  end

  describe 'ActiveRecord create' do
    let(:record) do
      MagicLinks::MagicToken.create!(
        magic_token_authenticatable: user,
        target_path: target_path,
        action_scope: action_scope
      )
    end
    let(:bearer) { record.token }

    include_examples 'stores a hash instead of the bearer'
  end

  describe 'MagicLinks::MagicLinksHelper.magic_link_for' do
    let(:link) { MagicLinks::MagicLinksHelper.magic_link_for(user, :credential_storage, target_path) }
    let(:bearer) { link.split('/').last }
    let(:record) { MagicLinks::MagicToken.order(:id).last }

    include_examples 'stores a hash instead of the bearer'
  end

  describe 'MagicLinks::MagicLinksHelper.magic_url_for' do
    let(:url) { MagicLinks::MagicLinksHelper.magic_url_for(user, :credential_storage, target_path, 1.hour) }
    let(:bearer) { URI.parse(url).path.split('/').last }
    let(:record) { MagicLinks::MagicToken.order(:id).last }

    include_examples 'stores a hash instead of the bearer'
  end

  describe 'MagicLinks::MagicLinksHelper instance magic_link_for' do
    let(:helper) { Object.new.extend(MagicLinks::MagicLinksHelper) }
    let(:link) { helper.magic_link_for(user, :credential_storage, target_path) }
    let(:bearer) { link.split('/').last }
    let(:record) { MagicLinks::MagicToken.order(:id).last }

    include_examples 'stores a hash instead of the bearer'
  end
end
