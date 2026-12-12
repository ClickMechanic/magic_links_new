module MagicLinks
  class MagicToken < ApplicationRecord
    belongs_to :magic_token_authenticatable, polymorphic: true

    validate :token_presence
    validates :target_path, presence: true
    validates :action_scope, presence: true
    validate :token_expiry

    after_initialize :ensure_token, if: :new_record?
    before_create :ensure_unique_token

    # The token column holds a keyed digest of the bearer token, never the bearer
    # itself. The raw value is only available, in memory, on the instance that
    # generated it.
    attr_reader :token

    TOKEN_STRENGTHS = {
      mild: 8,
      moderate: 16,
      strong: 32,
    }.with_indifferent_access.freeze

    class << self
      TOKEN_STRENGTHS.each_key do |strength|
        define_method(strength) do |authenticatable, target_path, action_scope|
          MagicToken.new(target_path: target_path, action_scope: action_scope).tap do |token|
            token.magic_token_authenticatable = authenticatable
            token.send(:strength=, strength)
            token.save!
          end
        end
      end

      def for(authenticatable:, target_path:, action_scope:, strength:, expiry: nil)
        send(strength, authenticatable, target_path, action_scope).tap do |token|
          token.expire_in(expiry) if expiry.present?
        end
      end

      def find_by_token(token)
        return if token.blank?

        find_by(token: digest(token))
      end

      def digest(token)
        return if token.blank?

        Devise.token_generator.digest(self, :magic_links_magic_token, token.to_s)
      end
    end

    def token=(value)
      @token = value
      write_attribute(:token, self.class.digest(value))
    end

    def expired?
      expires_at&.past?
    end

    def expire_in(duration)
      update_attribute :expires_at, (Time.zone.now + duration)
      self
    end

    def mild?
      strength == :mild
    end

    def moderate?
      strength == :moderate
    end

    def strong?
      strength == :strong
    end

    def scope
      return unless magic_token_authenticatable.present?

      magic_token_authenticatable.model_name.singular.to_sym
    end

    private

    def token_expiry
      return unless expired?

      errors.add(:base, 'Token has expired')
    end

    def token_digest
      read_attribute(:token)
    end

    def token_presence
      errors.add(:token, :blank) if token_digest.blank?
    end

    def strength=(val)
      self.token = generate_token(val)
    end

    def strength
      token_strength || :moderate
    end

    def token_strength
      return unless token

      case token.length
      when 32..64
        :strong
      when 16..31
        :moderate
      else
        :mild
      end
    end

    def ensure_token
      self.token = generate_token(strength) if token_digest.blank?
    end

    def generate_token(strength)
      Devise.friendly_token(TOKEN_STRENGTHS[strength])
    end

    def ensure_unique_token
      ensure_token
      loop do
        return unless MagicToken.where(token: token_digest).exists?

        self.token = generate_token(strength)
      end
    end
  end
end
