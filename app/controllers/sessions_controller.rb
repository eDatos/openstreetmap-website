# frozen_string_literal: true

class SessionsController < ApplicationController
  include SessionMethods

  layout :site_layout

  before_action :authorize_web, :except => [:destroy]
  before_action -> { authorize_web(:skip_terms => true) }, :only => [:destroy]
  before_action :set_locale
  before_action :check_database_readable
  before_action :require_cookies, :only => [:new]

  authorize_resource :class => false

  allow_all_form_action :only => :new

  def new
    referer = safe_referer(params[:referer]) if params[:referer]

    @safe_referer = referer
    @safe_referer = nil if referer != params[:referer]

    parse_oauth_referer referer

    # Custom-OSM (EDATOS-5806): SSO-only via CAS. There is a single way to authenticate, so a clean
    # visit to /login skips this page entirely and bounces straight to CAS via a bare, layout-less
    # auto-submitting form (submits before the page paints, so the redirect is transparent — no
    # intermediate OSM page is shown). We do NOT do this when already logged in or after a login
    # error: that would loop forever (e.g. an account with no CAPTURA_GEO role).
    if Auth.cas? && current_user.nil? && flash[:error].blank?
      render "cas_redirect", :layout => false
    end
  end

  def create
    # Custom-OSM (EDATOS-5806): SSO-only. When CAS is enabled, local password authentication is
    # disabled; all interactive access goes through the CAS provider.
    if Auth.cas?
      redirect_to login_path(:referer => params[:referer])
      return
    end

    session[:remember_me] = params[:remember_me] == "yes"

    referer = safe_referer(params[:referer]) if params[:referer]

    password_authentication(params.expect(:username).strip, params.expect(:password), referer)
  end

  def destroy
    @title = t ".title"

    # Custom-OSM (EDATOS-5806): single logout. With CAS SSO, clearing only the local OSM session
    # leaves the CAS session alive, so the next login silently re-authenticates the previous user.
    # We clear the local session and bounce the browser to the CAS global logout (see
    # cas_logout_url) so the CAS SSO session (TGT) is terminated too. We accept GET as well as POST
    # so OSMCha (which authenticates by delegation through this OSM) can cascade its own logout here
    # with a plain top-level navigation. In the legacy password-login mode (CAS disabled) the
    # upstream behaviour is kept untouched.
    if Auth.cas?
      session.delete(:pending_user)
      session.delete(:user)
      session_expires_automatically

      redirect_to cas_logout_url, :allow_other_host => true
      return
    end

    if request.post?
      session.delete(:pending_user)
      session.delete(:user)
      session_expires_automatically

      referer = safe_referer(params[:referer]) if params[:referer]

      redirect_to referer || { :controller => "site", :action => "index" }
    end
  end

  private

  ##
  # Custom-OSM (EDATOS-5806): CAS logout URL. The OIDC end_session (/oidc/oidcLogout) does NOT
  # terminate the CAS SSO session in this Apereo deployment (the browser reaches it with a valid
  # id_token_hint but the TGT survives), so we use the CAS-protocol GLOBAL logout (outside /oidc),
  # which destroys the TGT reliably. Derived from cas_oidc_issuer (no extra config): strip the
  # trailing /oidc and append /logout. `service` is where the CAS returns after logout if it allows
  # service redirects; otherwise it shows its own logout page (the user is logged out either way).
  def cas_logout_url
    base = Settings.cas_oidc_issuer.sub(%r{/oidc/?\z}, "")
    service = url_for(:controller => "site", :action => "index", :only_path => false)
    "#{base}/logout?#{{ :service => service }.to_query}"
  end

  ##
  # handle password authentication
  def password_authentication(username, password, referer = nil)
    user = User.lookup(username)

    if user&.password_expired?
      redirect_to user_forgot_password_path, :warning => t("sessions.new.reset_to_login")
    elsif user&.password_matches?(password)
      if user.pending?
        unconfirmed_login(user, referer)
      elsif user.suspended?
        failed_login({ :partial => "sessions/suspended_flash" }, username, referer)
      else
        successful_login(user, referer)
      end
    else
      failed_login(t("sessions.new.auth failure"), username, referer)
    end
  end
end
