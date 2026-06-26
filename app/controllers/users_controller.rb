# frozen_string_literal: true

class UsersController < ApplicationController
  include EmailMethods
  include SessionMethods
  include UserMethods

  layout :site_layout

  skip_before_action :verify_authenticity_token, :only => [:auth_success]
  before_action :authorize_web
  before_action :set_locale
  before_action :check_database_readable

  authorize_resource

  before_action :check_database_writable, :only => [:new, :go_public]
  before_action :require_cookies, :only => [:new]

  allow_thirdparty_images :only => :show
  allow_social_login :only => :new

  content_security_policy(:only => [:new, :create]) do |policy|
    if Settings.turnstile_site_key
      policy.frame_src(*policy.frame_src, "challenges.cloudflare.com")
      policy.script_src(*policy.script_src, "challenges.cloudflare.com")
    end
  end

  def show
    @user = User.find_by(:display_name => params[:display_name])

    if @user && (@user.visible? || current_user&.administrator?)
      @title = @user.display_name
      @heatmap_frame = @user.public_heatmap?
    else
      render_unknown_user params[:display_name]
    end
  end

  def new
    @title = t ".title"
    @referer = safe_referer(params[:referer])

    parse_oauth_referer @referer

    if current_user
      # The user is logged in already, so don't show them the signup
      # page, instead send them to the home page
      redirect_to @referer || { :controller => "site", :action => "index" }
    elsif params.key?(:auth_provider) && params.key?(:auth_uid)
      @email_hmac = params[:email_hmac]

      self.current_user = User.new(:email => params[:email],
                                   :display_name => params[:nickname],
                                   :auth_provider => params[:auth_provider],
                                   :auth_uid => params[:auth_uid])

      if current_user.valid? || current_user.errors[:email].empty?
        flash.now[:notice] = render_to_string :partial => "auth_association"
      else
        flash.now[:warning] = t ".duplicate_social_email"
      end
    elsif check_signup_allowed?
      self.current_user = User.new
    else
      render :action => "blocked"
    end
  end

  def create
    self.current_user = User.new(user_params)

    if check_signup_allowed?(current_user.email)
      if current_user.auth_uid.present?
        # We are creating an account with external authentication and
        # no password was specified so create a random one
        current_user.pass_crypt = SecureRandom.base64(16)
        current_user.pass_crypt_confirmation = current_user.pass_crypt
      end

      if current_user.invalid?
        # Something is wrong with a new user, so rerender the form
        render :action => "new"
      elsif Settings.turnstile_site_key && !valid_turnstile_response?(params["cf-turnstile-response"])
        # Invalid turnstile response, so rerender the form
        flash.now[:error] = t ".not_human"
        render :action => "new"
      else
        # Save the user record
        if save_new_user params[:email_hmac]
          SIGNUP_IP_LIMITER&.update(request.remote_ip)
          SIGNUP_EMAIL_LIMITER&.update(canonical_email(current_user.email))

          flash[:matomo_goal] = Settings.matomo["goals"]["signup"] if defined?(Settings.matomo)

          referer = welcome_path(welcome_options(params[:referer]))

          if current_user.status == "active"
            successful_login(current_user, referer)
          else
            session[:pending_user] = current_user.id
            UserMailer.with(
              :user => current_user,
              :token => current_user.generate_token_for(:new_user),
              :referer => referer
            ).signup_confirm.deliver_later
            redirect_to :controller => :confirmations, :action => :confirm, :display_name => current_user.display_name
          end
        else
          render :action => "new", :referer => params[:referer]
        end
      end
    else
      render :action => "blocked"
    end
  end

  def go_public
    current_user.data_public = true
    current_user.save
    flash[:notice] = t ".flash success"
    redirect_to account_path
  end

  ##
  # omniauth success callback
  def auth_success
    referer = request.env["omniauth.params"]["referer"]
    auth_info = request.env["omniauth.auth"]

    provider = auth_info[:provider]
    uid = auth_info[:uid]
    name = auth_info[:info][:name]
    email = auth_info[:info][:email]

    # Custom-OSM (EDATOS-5806): CAS access control. The CAS token carries an "acl" claim with
    # "<cas_app_code>#<ROLE>" entries; a user without any role for our application is denied.
    if provider == "cas"
      cas_roles = cas_application_roles(auth_info)
      if cas_roles.empty?
        failed_login(t(".cas_access_denied"), name, referer)
        return
      end
    end

    email_verified = case provider
                     when "google", "apple", "facebook", "microsoft", "github", "wikipedia", "cas"
                       true
                     else
                       false
                     end

    if settings = session.delete(:new_user_settings)
      current_user.auth_provider = provider
      current_user.auth_uid = uid

      update_user(current_user, settings)

      flash.discard

      session[:user_errors] = current_user.errors.as_json

      redirect_to account_path
    else
      user = User.find_by(:auth_provider => provider, :auth_uid => uid)

      if user.nil? && provider == "google"
        openid_url = auth_info[:extra][:id_info]["openid_id"]
        user = User.find_by(:auth_provider => "openid", :auth_uid => openid_url) if openid_url
        user&.update(:auth_provider => provider, :auth_uid => uid)
      end

      # Custom-OSM (EDATOS-5806): SSO-only via CAS. Auto-provision the account on first login
      # instead of redirecting to the signup form, and reconcile OSM roles from the CAS "acl"
      # on every login so role changes in CAS propagate.
      if provider == "cas"
        user ||= create_cas_user(name, email, uid, auth_info)
        if user.nil?
          failed_login(t(".cas_access_denied"), name, referer)
          return
        end
        assign_cas_roles(user, cas_roles)
      end

      if user
        case user.status
        when "pending"
          unconfirmed_login(user, referer)
        when "active", "confirmed"
          successful_login(user, referer)
        when "suspended"
          failed_login({ :partial => "sessions/suspended_flash" }, user.display_name, referer)
        else
          failed_login(t("sessions.new.auth failure"), user.display_name, referer)
        end
      else
        email_hmac = UsersController.message_hmac(email) if email_verified && email
        redirect_to :action => "new", :nickname => name, :email => email, :email_hmac => email_hmac,
                    :auth_provider => provider, :auth_uid => uid, :referer => referer
      end
    end
  end

  ##
  # omniauth failure callback
  def auth_failure
    flash[:error] = t(params[:message], :scope => "users.auth_failure", :default => t(".unknown_error"))

    origin = safe_referer(params[:origin]) if params[:origin]

    redirect_to origin || login_url
  end

  def self.message_hmac(text)
    sha256 = Digest::SHA256.new
    sha256 << Rails.application.key_generator.generate_key("openstreetmap/email_address")
    sha256 << text
    Base64.urlsafe_encode64(sha256.digest)
  end

  private

  ##
  # Custom-OSM (EDATOS-5806): roles granted to this application (Settings.cas_app_code) extracted
  # from the CAS "acl" claim. The claim is a list of "<APP_CODE>#<ROLE>" strings; we return the
  # bare role names (e.g. "ADMINISTRADOR") for our application code only.
  def cas_application_roles(auth_info)
    app_code = Settings.cas_app_code
    # Entries look like "<APP_CODE>#<ROLE>#" (CAS appends a trailing separator), so split on "#"
    # and match the application code / role positionally rather than stripping a prefix.
    cas_claim_values(auth_info, Settings.cas_acl_claim).filter_map do |entry|
      parts = entry.to_s.split("#")
      parts[1] if parts[0] == app_code && parts[1].present?
    end
  end

  ##
  # Read a claim from the omniauth auth hash, preferring the userinfo (extra.raw_info) and falling
  # back to the decoded id_token payload (some IdPs only expose group/acl claims in the id_token).
  def cas_claim_values(auth_info, claim_name)
    raw = auth_info.dig(:extra, :raw_info) || {}
    value = raw[claim_name]
    value = cas_id_token_claims(auth_info)[claim_name] if value.nil?
    Array.wrap(value)
  end

  def cas_id_token_claims(auth_info)
    id_token = auth_info.dig(:credentials, :id_token)
    payload = id_token&.split(".")&.at(1)
    return {} unless payload

    JSON.parse(Base64.urlsafe_decode64(payload + ("=" * (-payload.length % 4))))
  rescue StandardError
    {}
  end

  ##
  # Custom-OSM (EDATOS-5806): provision an OSM account for a CAS user on first login. Login is via
  # CAS, so a random password is stored only to satisfy the model validation (never used).
  def create_cas_user(name, email, uid, auth_info)
    raw = auth_info.dig(:extra, :raw_info) || {}
    login = raw["preferred_username"].presence || raw["nickname"].presence || name.presence || email
    password = SecureRandom.base64(48)

    user = User.new(
      :email => email.presence || cas_fallback_email(uid, login),
      :display_name => cas_unique_display_name(login),
      :auth_provider => "cas",
      :auth_uid => uid
    )
    user.pass_crypt = password
    user.pass_crypt_confirmation = password
    user.terms_seen = true
    user.terms_agreed = Time.now.utc
    user.tou_agreed = Time.now.utc
    user.data_public = true
    user.languages = http_accept_language.user_preferred_languages

    unless user.save
      logger.warn "CAS auto-provisioning failed for #{user.display_name.inspect}: #{user.errors.full_messages.join(', ')}"
      return nil
    end

    # status is an AASM column (direct assignment disabled); activate via the event.
    user.activate!
    user
  end

  ##
  # Build a URL-safe, unique OSM display name from the CAS login.
  def cas_unique_display_name(login)
    base = login.to_s.strip.gsub(/[^[:alnum:]_-]+/, "_").gsub(/\A_+|_+\z/, "")
    base = "user" if base.length < 3
    name = base
    suffix = 1
    while User.where("LOWER(display_name) = LOWER(?)", name).exists?
      suffix += 1
      name = "#{base}_#{suffix}"
    end
    name
  end

  ##
  # Synthesise a valid, unique email when the CAS does not release one (the requested scopes are
  # openid/profile/groups, which need not include email).
  def cas_fallback_email(uid, login)
    host = begin
      URI(Settings.cas_oidc_issuer).host
    rescue StandardError
      "cas.local"
    end
    local = login.to_s.gsub(/[^[:alnum:]._-]+/, "").presence || "user-#{uid}"
    "#{local}@#{host}"
  end

  ##
  # Custom-OSM (EDATOS-5806): reconcile native OSM roles from the CAS application roles. Only the
  # roles we manage (administrator/moderator) are added/removed; other roles (e.g. importer) are
  # left untouched so they can still be granted manually.
  def assign_cas_roles(user, cas_roles)
    desired = []
    desired |= %w[administrator moderator] if cas_roles.include?(Settings.cas_role_admin)
    desired |= %w[moderator] if cas_roles.include?(Settings.cas_role_osmcha)
    desired &= UserRole::ALL_ROLES

    managed = %w[administrator moderator]
    existing = user.roles.map(&:role)

    (desired - existing).each { |role| user.roles.create(:role => role, :granter_id => user.id) }
    (managed - desired).each { |role| user.roles.where(:role => role).destroy_all }
  end

  def save_new_user(email_hmac)
    current_user.data_public = true
    current_user.description = "" if current_user.description.nil?
    current_user.creation_address = request.remote_ip
    current_user.languages = if request.cookies["_osm_locale"]
                               Locale.list(request.cookies["_osm_locale"])
                             else
                               http_accept_language.user_preferred_languages
                             end
    current_user.terms_agreed = Time.now.utc
    current_user.tou_agreed = Time.now.utc
    current_user.terms_seen = true

    if current_user.auth_uid.blank?
      current_user.auth_provider = nil
      current_user.auth_uid = nil
    elsif email_hmac && ActiveSupport::SecurityUtils.secure_compare(email_hmac, UsersController.message_hmac(current_user.email))
      current_user.activate
    end

    current_user.save
  end

  def welcome_options(referer = nil)
    uri = URI(referer) if referer.present?

    return { "oauth_return_url" => uri&.to_s } if uri&.path == oauth_authorization_path

    begin
      %r{map=(.*)/(.*)/(.*)}.match(uri.fragment) do |m|
        editor = Rack::Utils.parse_query(uri.query).slice("editor")
        return { "zoom" => m[1], "lat" => m[2], "lon" => m[3] }.merge(editor)
      end
    rescue StandardError
      # Use default
    end
  end

  ##
  # return permitted user parameters
  def user_params
    params.expect(:user => [:email, :display_name,
                            :auth_provider, :auth_uid,
                            :pass_crypt, :pass_crypt_confirmation])
  end

  ##
  # check signup acls
  def check_signup_allowed?(email = nil)
    domain = if email.nil?
               nil
             else
               email.split("@").last
             end

    mx_servers = if domain.nil?
                   nil
                 else
                   domain_mx_servers(domain)
                 end

    return true if Acl.allow_account_creation?(request.remote_ip, :domain => domain, :mx => mx_servers)

    blocked = Acl.no_account_creation?(request.remote_ip, :domain => domain, :mx => mx_servers)

    blocked ||= SIGNUP_IP_LIMITER && !SIGNUP_IP_LIMITER.allow?(request.remote_ip)

    blocked ||= email && SIGNUP_EMAIL_LIMITER && !SIGNUP_EMAIL_LIMITER.allow?(canonical_email(email))

    logger.info "Blocked signup from #{request.remote_ip} for #{email}" if blocked

    !blocked
  end

  ##
  # check if a turnstile response is valid
  def valid_turnstile_response?(turnstile_response)
    response = OSM.http_client.post("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
                                      :secret => Settings.turnstile_secret_key,
                                      :response => turnstile_response,
                                      :remoteip => request.remote_ip
                                    })

    return false unless response.success?

    parsed_response = JSON.parse(response.body)

    parsed_response["success"]
  end
end
