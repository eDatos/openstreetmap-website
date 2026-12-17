# frozen_string_literal: true

# EDATOS-5806: CAS (Apereo, OpenID Connect mode) integration. This module and the
# patches under lib/cas/ hold every CAS-specific behaviour, so that no upstream file has to carry
# it and the fork stays rebaseable. The patches are installed in config/initializers/cas.rb.
#
# Configuration lives in Settings (cas_*), rendered at runtime into config/settings.local.yml from
# deploy.env by osm-seed's start.sh. CAS is enabled if and only if cas_oidc_issuer is present.
module Cas
  PROVIDER = "cas"

  # Native OSM roles derived from the CAS roles. Only these are added/removed on login; any other
  # role (e.g. importer) is left untouched so it can still be granted manually.
  MANAGED_ROLES = %w[administrator moderator].freeze

  def self.enabled?
    Settings.key?(:cas_oidc_issuer)
  end

  ##
  # Roles granted to this application (Settings.cas_app_code) extracted from the CAS "acl" claim.
  # The claim is a list of "<APP_CODE>#<ROLE>" strings; we return the bare role names (e.g.
  # "ADMINISTRADOR") for our application code only.
  def self.application_roles(auth_info)
    app_code = Settings.cas_app_code
    # Entries look like "<APP_CODE>#<ROLE>#" (CAS appends a trailing separator), so split on "#"
    # and match the application code / role positionally rather than stripping a prefix.
    claim_values(auth_info, Settings.cas_acl_claim).filter_map do |entry|
      parts = entry.to_s.split("#")
      parts[1] if parts[0] == app_code && parts[1].present?
    end
  end

  ##
  # Read a claim from the omniauth auth hash, preferring the userinfo (extra.raw_info) and falling
  # back to the decoded id_token payload (some IdPs only expose group/acl claims in the id_token).
  def self.claim_values(auth_info, claim_name)
    raw = auth_info.dig(:extra, :raw_info) || {}
    value = raw[claim_name]
    value = id_token_claims(auth_info)[claim_name] if value.nil?
    Array.wrap(value)
  end

  def self.id_token_claims(auth_info)
    id_token = auth_info.dig(:credentials, :id_token)
    payload = id_token&.split(".")&.at(1)
    return {} unless payload

    JSON.parse(Base64.urlsafe_decode64(payload + ("=" * (-payload.length % 4))))
  rescue StandardError
    {}
  end

  ##
  # Provision an OSM account for a CAS user on first login. Login is via CAS, so a random password
  # is stored only to satisfy the model validation (never used). Returns nil if the user could not
  # be saved.
  def self.provision_user(auth_info, languages)
    raw = auth_info.dig(:extra, :raw_info) || {}
    uid = auth_info[:uid]
    email = auth_info[:info][:email]
    login = raw["preferred_username"].presence || raw["nickname"].presence ||
            auth_info[:info][:name].presence || email
    password = SecureRandom.base64(48)

    user = User.new(
      :email => email.presence || fallback_email(uid, login),
      :display_name => unique_display_name(login),
      :auth_provider => PROVIDER,
      :auth_uid => uid
    )
    user.pass_crypt = password
    user.pass_crypt_confirmation = password
    user.terms_seen = true
    user.terms_agreed = Time.now.utc
    user.tou_agreed = Time.now.utc
    user.data_public = true
    user.languages = languages

    unless user.save
      Rails.logger.warn { "CAS auto-provisioning failed for #{user.display_name.inspect}: #{user.errors.full_messages.join(', ')}" }
      return nil
    end

    # status is an AASM column (direct assignment disabled); activate via the event.
    user.activate!
    user
  end

  ##
  # Build a URL-safe, unique OSM display name from the CAS login.
  def self.unique_display_name(login)
    base = login.to_s.strip.gsub(/[^[:alnum:]_-]+/, "_").gsub(/\A_+|_+\z/, "")
    base = "user" if base.length < 3
    name = base
    suffix = 1
    while User.exists?(["LOWER(display_name) = LOWER(?)", name])
      suffix += 1
      name = "#{base}_#{suffix}"
    end
    name
  end

  ##
  # Synthesise a valid, unique email when the CAS does not release one (the requested scopes are
  # openid/profile/groups, which need not include email).
  def self.fallback_email(uid, login)
    host = begin
      URI(Settings.cas_oidc_issuer).host
    rescue StandardError
      "cas.local"
    end
    local = login.to_s.gsub(/[^[:alnum:]._-]+/, "").presence || "user-#{uid}"
    "#{local}@#{host}"
  end

  ##
  # Reconcile native OSM roles from the CAS application roles (see MANAGED_ROLES).
  def self.assign_roles(user, cas_roles)
    desired = []
    desired |= %w[administrator moderator] if cas_roles.include?(Settings.cas_role_admin)
    desired |= %w[moderator] if cas_roles.include?(Settings.cas_role_osmcha)
    desired &= UserRole::ALL_ROLES

    existing = user.roles.map(&:role)

    (desired - existing).each { |role| user.roles.create(:role => role, :granter_id => user.id) }
    (MANAGED_ROLES - desired).each { |role| user.roles.where(:role => role).destroy_all }
  end

  ##
  # EDATOS-5926: CAS-protocol GLOBAL logout, not the OIDC end_session (which does not kill the
  # SSO here). From the shared metamac.security.cas_service_logout_url. See CLAUDE.md, "Single logout".
  def self.logout_url(service)
    base = configured_logout_url || derived_logout_url
    separator = base.include?("?") ? "&" : "?"
    "#{base}#{separator}#{{ :service => service }.to_query}"
  end

  def self.configured_logout_url
    return nil unless Settings.respond_to?(:cas_service_logout_url)

    Settings.cas_service_logout_url.presence
  end

  ##
  # EDATOS-5926: fallback for a deployment whose common metadata has no logout key yet.
  def self.derived_logout_url
    base = Settings.cas_oidc_issuer.sub(%r{/oidc/?\z}, "")
    "#{base}/logout"
  end
end
