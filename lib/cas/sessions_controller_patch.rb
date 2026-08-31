# frozen_string_literal: true

module Cas
  # EDATOS-5806: SSO-only login/logout. Prepended to SessionsController (see
  # config/initializers/cas.rb) so that upstream's sessions_controller.rb and sessions/new.html.erb
  # need no modification. With CAS disabled every action falls through to `super` and the upstream
  # password-login behaviour is untouched.
  module SessionsControllerPatch
    def new
      super

      return if !Cas.enabled? || performed?

      if current_user.nil? && flash[:error].blank?
        # There is a single way to authenticate, so a clean visit to /login skips the login page
        # entirely and bounces straight to CAS via a bare, layout-less auto-submitting form (it
        # submits before the page paints, so the redirect is transparent — no intermediate OSM page
        # is shown). We do NOT do this when already logged in or after a login error: that would
        # loop forever (e.g. an account with no CAPTURA_GEO role).
        render "cas_redirect", :layout => false
      else
        # Our own login page (upstream's sessions/new is left alone): just the CAS button.
        render "cas_login"
      end
    end

    def create
      return super unless Cas.enabled?

      # When CAS is enabled, local password authentication is disabled; all interactive access goes
      # through the CAS provider.
      redirect_to login_path(:referer => params[:referer])
    end

    def destroy
      return super unless Cas.enabled?

      # Single logout. Clearing only the local OSM session leaves the CAS session alive, so the next
      # login would silently re-authenticate the previous user. We clear the local session and
      # bounce the browser to the CAS global logout (see Cas.logout_url) so the CAS SSO session
      # (TGT) is terminated too. We accept GET as well as POST so OSMCha (which authenticates by
      # delegation through this OSM) can cascade its own logout here with a plain top-level
      # navigation.
      session.delete(:pending_user)
      session.delete(:user)
      session_expires_automatically

      redirect_to Cas.logout_url(url_for(:controller => "site", :action => "index", :only_path => false)),
                  :allow_other_host => true
    end
  end
end
