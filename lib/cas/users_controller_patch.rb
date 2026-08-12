# frozen_string_literal: true

module Cas
  # EDATOS-5806: CAS access control and auto-provisioning for the omniauth callback.
  # Prepended to UsersController (see config/initializers/cas.rb) so that upstream's
  # users_controller.rb needs no modification at all.
  #
  # Everything happens BEFORE `super`: we deny the login when the CAS "acl" claim carries no role
  # for our application, and otherwise make sure the OSM account exists and its roles match the CAS
  # ones. Upstream's own auth_success then finds the account with
  # `User.find_by(:auth_provider => provider, :auth_uid => uid)` and logs it in through its normal
  # path (status check -> successful_login), so we never duplicate upstream logic here.
  #
  # NOTE for rebases: this depends on upstream keeping that (auth_provider, auth_uid) lookup. If it
  # ever changes, first-login provisioning would silently stop working — re-run the CAS login flow
  # after rebasing (see CLAUDE.md, "Authentication via CAS").
  module UsersControllerPatch
    def auth_success
      auth_info = request.env["omniauth.auth"]

      return super unless auth_info[:provider] == Cas::PROVIDER

      referer = request.env["omniauth.params"]["referer"]
      name = auth_info[:info][:name]
      denied = t("users.auth_success.cas_access_denied")

      # The CAS token carries an "acl" claim with "<cas_app_code>#<ROLE>" entries; a user without
      # any role for our application is denied.
      cas_roles = Cas.application_roles(auth_info)
      return failed_login(denied, name, referer) if cas_roles.empty?

      # Linking a provider from the account settings page: upstream updates current_user with the
      # pending settings, there is nothing to provision. Peek at the key, upstream deletes it.
      return super if session[:new_user_settings]

      # Auto-provision the account on first login instead of redirecting to the signup form, and
      # reconcile the OSM roles from the CAS "acl" on every login so role changes in CAS propagate.
      user = User.find_by(:auth_provider => Cas::PROVIDER, :auth_uid => auth_info[:uid]) ||
             Cas.provision_user(auth_info, http_accept_language.user_preferred_languages)
      return failed_login(denied, name, referer) if user.nil?

      Cas.assign_roles(user, cas_roles)

      super
    end
  end
end
