# frozen_string_literal: true

# EDATOS-5806: install the CAS patches (see lib/cas/). Prepending keeps the CAS
# behaviour out of the upstream classes, which stay byte-identical to upstream for rebases.
#
# The prepends run inside to_prepare because Auth and the controllers are autoloaded, reloadable
# constants: referencing them from the initializer body would break autoloading (and would not
# survive a reload in development). They are installed unconditionally — each patched method checks
# Cas.enabled? / the omniauth provider itself, so nothing here depends on Settings being loaded yet.
Rails.application.config.to_prepare do
  Auth.singleton_class.prepend(Cas::AuthPatch)
  UsersController.prepend(Cas::UsersControllerPatch)
  SessionsController.prepend(Cas::SessionsControllerPatch)
end
