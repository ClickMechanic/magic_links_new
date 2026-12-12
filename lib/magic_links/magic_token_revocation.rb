# frozen_string_literal: true
module MagicLinks
  # Magic tokens are bearer credentials, so a password change or reset must
  # revoke them just as Devise invalidates sessions and remember-me cookies.
  module MagicTokenRevocation
    extend ActiveSupport::Concern

    included do
      after_update :revoke_magic_tokens, if: :magic_token_password_changed?
    end

    private

    def magic_token_password_changed?
      has_attribute?(:encrypted_password) && saved_change_to_attribute?(:encrypted_password)
    end

    def revoke_magic_tokens
      MagicLinks::MagicToken.where(magic_token_authenticatable: self).delete_all
    end
  end
end
