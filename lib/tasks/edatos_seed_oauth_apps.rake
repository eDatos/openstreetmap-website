# frozen_string_literal: true

# EDATOS-5926: (re)create the built-in OAuth2 applications with the FIXED uid/secret provided by the
# eDatos common metadata (via ENV), so the metadata is the single source of truth. See CLAUDE.md.
namespace :oauth do
  desc "EDATOS-5926: seed the iD, web-site and OSMCha OAuth2 apps with fixed uid/secret (idempotent)"
  task :edatos_seed_apps => :environment do
    owner = User.find_by!(:display_name => "admin")

    # find-or-create by uid (an explicit uid/secret is kept; Doorkeeper only generates when blank). The
    # secret goes through the configured strategy (store_secret) so it is hashed like Doorkeeper's own —
    # a plain `secret=` would store plaintext and fail confidential-client authentication.
    seed = lambda do |name:, uid:, scopes:, redirect_uri:, confidential:, secret: nil|
      raise "EDATOS-5926: missing uid for OAuth application #{name.inspect}" if uid.to_s.empty?

      # EDATOS-5941: an existing app is reconciled too, so a changed public URL (redirect_uri) or secret
      # in the metadata reaches the apidb on the next boot instead of being ignored.
      app = Oauth2Application.find_or_initialize_by(:uid => uid)
      created = app.new_record?
      app.assign_attributes(:name => name, :scopes => scopes, :redirect_uri => redirect_uri,
                            :confidential => confidential)
      app.owner = owner if created
      Doorkeeper.config.application_secret_strategy.store_secret(app, :secret, secret) unless secret.to_s.empty?
      if app.changed?
        app.save!
        puts "[oauth:edatos_seed_apps] #{name}: #{created ? 'created' : 'updated'}"
      else
        puts "[oauth:edatos_seed_apps] #{name}: up to date"
      end
    end

    # iD and the web site never perform a redirect flow (their token is minted server-side by
    # User#oauth_token), so a native OOB redirect_uri keeps them valid without any host/SSL concern.
    oob = "urn:ietf:wg:oauth:2.0:oob"

    seed.call(:name => "Local iD", :uid => ENV["OPENSTREETMAP_id_key"], :confidential => false,
              :scopes => "read_prefs write_prefs write_api read_gpx write_gpx write_notes",
              :redirect_uri => oob)

    seed.call(:name => "OpenStreetMap Web Site", :uid => ENV["OAUTH_CLIENT_ID"], :secret => ENV["OAUTH_KEY"],
              :confidential => true, :scopes => "write_api write_notes", :redirect_uri => oob)

    # OSMCha is a real external client: its redirect_uri must match what it sends (OSMCHA_PUBLIC_URL +
    # /authorized). The edatos_oauth_localhost_redirect initializer lets the http://localhost value pass.
    seed.call(:name => "OSMCha", :uid => ENV["OSMCHA_OAUTH_KEY"], :secret => ENV["OSMCHA_OAUTH_SECRET"],
              :confidential => true, :scopes => "read_prefs write_api",
              :redirect_uri => "#{ENV['OSMCHA_PUBLIC_URL'].to_s.chomp('/')}/authorized")
  end
end
