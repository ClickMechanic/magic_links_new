# frozen_string_literal: true
module MagicLinks
  module SignOut
    SIGNED_OUT_SCOPES_KEY = 'magic_links.signed_out_scopes'

    class << self
      def cookie_key(scope)
        "#{scope}_magic_token"
      end

      def expire(warden, scope)
        warden.cookies.delete(cookie_key(scope))
        signed_out_scopes(warden.env) << scope.to_sym
      end

      def signed_out?(env, scope)
        signed_out_scopes(env).include?(scope.to_sym)
      end

      private

      def signed_out_scopes(env)
        env[SIGNED_OUT_SCOPES_KEY] ||= Set.new
      end
    end

    # Devise skips Warden#logout when no scope is stored in the session, which
    # is always the case for magic-token logins (the strategy does not store).
    module SessionsController
      extend ActiveSupport::Concern

      included do
        prepend_before_action :expire_magic_link_access, only: :destroy
      end

      private

      def expire_magic_link_access
        scopes = Devise.sign_out_all_scopes ? Devise.mappings.keys : [resource_name]
        scopes.each { |scope| MagicLinks::SignOut.expire(warden, scope) }
      end
    end

    # Warden#logout without scopes only runs before_logout for scopes already
    # loaded in this request, so a magic-token scope that was never fetched
    # would keep its cookie.
    module WardenProxy
      def logout(*scopes)
        Devise.mappings.each_key { |scope| MagicLinks::SignOut.expire(self, scope) } if scopes.empty?
        super
      end
    end
  end
end

Warden::Proxy.prepend MagicLinks::SignOut::WardenProxy

Warden::Manager.before_logout do |_user, warden, options|
  MagicLinks::SignOut.expire(warden, options[:scope]) if options[:scope]
end
