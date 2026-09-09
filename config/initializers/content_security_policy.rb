# frozen_string_literal: true

# Be sure to restart your server when you modify this file.

# Define an application-wide content security policy.
# See the Securing Rails Applications Guide for more information:
# https://guides.rubyonrails.org/security.html#content-security-policy-header

Rails.application.configure do
  connect_src = [:self, "tile.openstreetmap.org", "api.thunderforest.com", "tile.tracestrack.com", "*.openstreetmap.fr", "vector.openstreetmap.org", "api.maptiler.com"]
  img_src = [:self, :data, "www.gravatar.com", "*.wp.com", "tile.openstreetmap.org", "gps.tile.openstreetmap.org", "api.thunderforest.com", "tile.tracestrack.com", "*.openstreetmap.fr"]
  script_src = [:self]
  # EDATOS-5829: style_src/font_src promoted to arrays so the eDatos navbar host can be appended below.
  style_src = [:self]
  font_src = [:self]

  connect_src << Settings.matomo["location"] if defined?(Settings.matomo)
  img_src << Settings.matomo["location"] if defined?(Settings.matomo)
  script_src << Settings.matomo["location"] if defined?(Settings.matomo)

  img_src << Settings.avatar_storage_url if Settings.key?(:avatar_storage_url)
  img_src << Settings.trace_image_storage_url if Settings.key?(:trace_image_storage_url)

  # EDATOS-5829: allow the external eDatos navbar (MetamacNavBar) assets when configured. The library
  # loads its own JS/CSS/fonts/images from its origin (and may call it back), so whitelist that host
  # across the relevant directives. Host derived from Settings.edatos_navbar_url (start.sh <- deploy.env).
  if Settings.key?(:edatos_navbar_url) && Settings.edatos_navbar_url.present?
    edatos_navbar_host = URI.parse(Settings.edatos_navbar_url).host
    if edatos_navbar_host
      script_src << edatos_navbar_host
      style_src << edatos_navbar_host
      font_src << edatos_navbar_host
      img_src << edatos_navbar_host
      connect_src << edatos_navbar_host
    end
  end

  # EDATOS-5831: allow the eDatos design-system token sheet (--edatos-* custom properties + the Open
  # Sans / Blogger Sans @font-face rules) when configured. It is only a stylesheet pulling webfonts,
  # so style_src/font_src suffice. Its host is derived independently of the navbar's: both usually
  # coincide, but the token sheet may well live on another origin.
  if Settings.key?(:edatos_theme_css_url) && Settings.edatos_theme_css_url.present?
    edatos_theme_css_host = URI.parse(Settings.edatos_theme_css_url).host
    if edatos_theme_css_host
      style_src << edatos_theme_css_host unless style_src.include?(edatos_theme_css_host)
      font_src << edatos_theme_css_host unless font_src.include?(edatos_theme_css_host)
    end
  end

  config.content_security_policy do |policy|
    policy.default_src :self
    policy.child_src(:self)
    policy.connect_src(*connect_src)
    policy.font_src(*font_src)
    policy.form_action(:self)
    policy.frame_ancestors(:self)
    policy.frame_src(:self)
    policy.img_src(*img_src)
    policy.manifest_src(:self)
    policy.media_src(:none)
    policy.object_src(:none)
    policy.plugin_types
    policy.script_src(*script_src)
    policy.style_src(*style_src)
    policy.worker_src(:blob)
    policy.manifest_src(:self)
    policy.report_uri(Settings.csp_report_url) if Settings.key?(:csp_report_url)
  end

  # Generate session nonces for permitted importmap, inline scripts, and inline styles.
  config.content_security_policy_nonce_generator = ->(_request) { SecureRandom.base64(24) }
  config.content_security_policy_nonce_directives = %w[script-src style-src]

  # Report violations without enforcing the policy.
  config.content_security_policy_report_only = true unless Settings.csp_enforce
end
