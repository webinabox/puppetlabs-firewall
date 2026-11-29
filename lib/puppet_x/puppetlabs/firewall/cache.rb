# frozen_string_literal: true

require 'puppet_x'

module PuppetX::Firewall # rubocop:disable Style/ClassAndModuleChildren
  # A read cache for `iptables-save` style command output and its parsed form,
  # scoped to a single catalog application.
  #
  # The Resource API calls a provider's `get` method once for every resource of
  # that type in the catalog. Without caching that means one full
  # `iptables-save`/`ip6tables-save` execution and a full parse of the entire
  # ruleset per managed rule, per run. Reads within one catalog application
  # share one snapshot; before each rule write the providers drop it and re-read,
  # so writes are always positioned and checked against the live ruleset.
  #
  # Scoping and invalidation:
  # - Entries are keyed to the object identity of Puppet's :current_environment
  #   context binding. That binding is not guaranteed to change between runs in
  #   one process (Puppet 7 binds it once at agent start-up); runs are kept apart
  #   because the agent daemon forks a child process for each run, and
  #   `agent --onetime`, `apply` and `resource` are single-run processes.
  # - Any provider action that changes rules or chains must call `invalidate`,
  #   which drops the whole cache so the next read re-executes the underlying
  #   command and observes the change.
  # - When no :current_environment binding is available caching is disabled and
  #   every read executes the underlying command, matching previous behaviour.
  class Cache
    class << self
      # Fetch the cached value for `key`, computing and caching the result of
      # the given block on a miss. Computes without caching when no run context
      # is available. A result for which `cache_if` returns false is returned
      # but not cached.
      def fetch(key, cache_if: nil)
        token = run_token
        return yield if token.nil?

        unless token.equal?(@run_token)
          @store = {}
          @run_token = token
        end

        return @store[key] if @store.key?(key)

        value = yield
        @store[key] = value if cache_if.nil? || cache_if.call(value)
        value
      end

      # Drop all cached data. Must be called after any operation that modifies
      # rules or chains.
      def invalidate
        @store = {}
      end

      private

      # The environment bound for the current catalog application, used as the
      # cache key; nil when no environment is bound, which disables caching.
      def run_token
        Puppet.lookup(:current_environment) { nil }
      rescue StandardError
        nil
      end
    end
  end
end
