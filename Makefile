# poppy-rs: development and publishing.
#
# Everything goes to public registries: npmjs for dependencies, jsr.io for the package. The
# environment's NPM_CONFIG_REGISTRY (a company mirror, say) would win over .npmrc, so it is
# overridden here for every recipe, including the Deno that `jsr publish` runs.

export NPM_CONFIG_REGISTRY := https://registry.npmjs.org/

NPX      := npx --yes
JSR      := $(NPX) jsr
PRETTIER := $(NPX) prettier
SOURCES  := src test test-d .github '*.ts' '*.json' README.md docs

VERSION     := $(shell node -p 'require("./package.json").version')
JSR_VERSION := $(shell node -p 'require("./jsr.json").version')

.DEFAULT_GOAL := help
.PHONY: help install typecheck test test-workerd check indent fmt fmt-check lint versions dry-run publish clean

help: ## list the goals
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  \033[36m%-13s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

install: ## install dependencies from npmjs
	npm install --no-audit --no-fund

typecheck: ## tsc for src (DOM lib, isolatedDeclarations) and test-d (Workers types, Hono)
	npm run typecheck

test: ## vitest on Node
	npm test

test-workerd: ## the same tests inside workerd (binds a local port)
	npm run test:workerd

check: fmt-check typecheck test test-workerd ## everything a release needs

indent: fmt ## alias for fmt
fmt: ## format the sources with Prettier (.prettierrc.json)
	$(PRETTIER) --write --log-level warn $(SOURCES)

fmt-check: ## fail if any file isn't formatted
	$(PRETTIER) --check $(SOURCES)

lint: fmt-check typecheck ## formatting and types, without the tests

versions: ## check package.json and jsr.json agree on the version
	@test "$(VERSION)" = "$(JSR_VERSION)" || { echo "package.json is $(VERSION) but jsr.json is $(JSR_VERSION)"; exit 1; }
	@echo "version $(VERSION)"

dry-run: versions ## simulate the JSR publish (slow types, file list); allows uncommitted changes
	$(JSR) publish --dry-run --allow-dirty

publish: versions ## publish to jsr.io as @abbaspour (opens a browser to approve); needs a clean tree
	@test -z "$$(git status --porcelain)" || { echo "commit or stash your changes first:"; git status --short; exit 1; }
	$(MAKE) typecheck test
	$(JSR) publish

clean: ## remove build and test leftovers (keeps node_modules)
	rm -rf dist coverage .wrangler *.log
