# frozen_string_literal: true

module Auth
  # Custom-OSM (EDATOS-5806): single predicate for "CAS SSO is enabled", reused by the sessions
  # controller and the login view so the activation condition lives in one place. Kept on Auth
  # (not the omniauth initializer) so it loads wherever Auth.providers already does.
  def self.cas?
    Settings.key?(:cas_oidc_issuer)
  end

  @providers = []
  @providers << "cas" if cas?
  @providers << "google" if Settings.key?(:google_auth_id)
  @providers << "apple" if Settings.key?(:apple_auth_id)
  @providers << "facebook" if Settings.key?(:facebook_auth_id)
  @providers << "microsoft" if Settings.key?(:microsoft_auth_id)
  @providers << "github" if Settings.key?(:github_auth_id)
  @providers << "wikipedia" if Settings.key?(:wikipedia_auth_id)
  @providers.freeze

  def self.providers
    @providers
  end
end
