# frozen_string_literal: true

module Cas
  # EDATOS-5806: expose "cas" as an authentication provider without touching
  # lib/auth.rb. Auth builds its provider list at load time and freezes it, so it cannot be appended
  # to; instead this is prepended to Auth's singleton class (see config/initializers/cas.rb) and
  # returns the list with "cas" first, which is what the auth_providers partial renders.
  module AuthPatch
    def providers
      return super unless Cas.enabled?

      [Cas::PROVIDER, *super].freeze
    end
  end
end
