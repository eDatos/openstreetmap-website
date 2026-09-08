# frozen_string_literal: true

# EDATOS-5926: re-exempt "localhost" from Doorkeeper's force_ssl_in_redirect_uri (upstream doorkeeper.rb
# only exempts 127.0.0.1/::1), so OSMCha's http://localhost:<port>/authorized registers in local production
# mode. Runs after doorkeeper.rb (initializers load name-sorted; "e" > "d"). Inert on real https deployments.
if defined?(Doorkeeper) && Doorkeeper.configuration
  # No public setter exists for this option; we override the config ivar (coupled to Doorkeeper 5.9.3).
  Doorkeeper.configuration.instance_variable_set(
    :@force_ssl_in_redirect_uri,
    ->(uri) { !Rails.env.development? && ["127.0.0.1", "::1", "localhost"].exclude?(uri.host) }
  )
end
