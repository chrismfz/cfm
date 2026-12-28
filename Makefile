# -------------------------------
# Project directories & binary
# -------------------------------
# One UTC timestamp per make run, and everything versioned comes from it: the
# rpm Version/Release, the .deb version, the CHANGELOG/tag date and the
# binary's -ldflags. Each used to call `date` on its own (the binary's at
# recipe time, minutes after parse in `make release`), so a run across UTC
# midnight could pair one day's Version with the next day's 00xxxx Release
# (sorting below the previous build) or stamp the binary a day off its package.
BUILD_TIME   ?= $(shell date -u +"%Y-%m-%dT%H:%M:%S")
BUILD_TIME   := $(BUILD_TIME)
ifeq ($(shell echo '$(BUILD_TIME)' | grep -Ex '[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z?'),)
$(error BUILD_TIME must be YYYY-MM-DDTHH:MM:SS (UTC), got "$(BUILD_TIME)")
endif
BUILD_DATE   := $(shell echo "$(BUILD_TIME)" | cut -c1-10 | tr - .)
BUILD_HMS    := $(shell echo "$(BUILD_TIME)" | cut -c12-19 | tr -d :)
VERSION      ?= $(BUILD_DATE)
TAG          ?= v$(VERSION)
# Release date for the CHANGELOG heading — UTC, date-only, always equal to the
# date portion of VERSION/TAG (kept separate because VERSION is overridden to
# carry a -HHMMSS suffix for the .deb below).
REL_DATE     := $(BUILD_DATE)

RPM_VERSION  := $(shell echo "$(VERSION)" | sed 's/-.*//; s/[^A-Za-z0-9._+~]/./g')
RPM_TS       := $(BUILD_HMS)
RPM_RELEASE  := 1.$(RPM_TS)
# Top %changelog entry date for the rpm spec, derived from RPM_VERSION so it is
# Version's date by construction. Empty when Version is not a YYYY.MM.DD date
# or date is not GNU date; the define is then skipped and the spec falls back
# to today (an empty --define would fail the build).
RPM_CHANGELOG_DATE := $(shell echo "$(RPM_VERSION)" | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$$' && LC_ALL=C date -u -d "$(subst .,-,$(RPM_VERSION))" +"%a %b %d %Y" 2>/dev/null)
RPM_ARCH     := $(shell rpm --eval '%{_arch}')


BIN_DIR := bin
MAIN_DIR := cmd/cfm
BINARY := $(BIN_DIR)/cfm
PKGROOT      ?= build/pkgroot
RPMTOP       ?= packaging/rpm
SPECFILE     ?= $(RPMTOP)/SPECS/cfm.spec
ARCH         ?= x86_64


override ARCH    := amd64
override VERSION := $(BUILD_DATE)-$(BUILD_HMS)
override PKGROOT := build/pkgroot
override OUTDIR  := build/deb
BIN := bin/cfm
CONFIG_DIR := configs
SCRIPTS_DIR := scripts
PLUGINS_DIR := plugins
DEB_SRC := packaging/debian/DEBIAN


# --- Remote Sync ---
REMOTE_USER ?= chris
REMOTE_HOST ?= repo.nixpal.com
REMOTE_PORT ?= 65535
REMOTE_DIR  ?= ~/packages/
SYNC_ON_RELEASE ?= 1

# rsync options (ασφαλής default)
RSYNC_FLAGS ?= -av --partial --inplace
SSH_CMD     ?= ssh -p $(REMOTE_PORT)


# -------------------------------
# Go build target config (CPU/OS)
# -------------------------------
GOOS    ?= linux
GOARCH  ?= amd64
GOAMD64 ?= v1
GOAMD64 := $(strip $(GOAMD64))
CGO_ENABLED ?= 0
# v1=vintage (μέγιστη συμβατότητα), v2, v3, v4

# -------------------------------
# Phony targets
# -------------------------------
.PHONY: help setup update build run clean git clean-deb clean-rpm distclean check-cli-transport lua test-lua test-js waf-modes waf-corpus waf-corpus-gotestwaf verify-bpf-bindings

# -------------------------------
# Help
# -------------------------------
help: ## Show this help message
	@echo ""
	@echo "Available targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' Makefile | sort | \
	awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'
	@echo ""

# -------------------------------
# Setup
# -------------------------------
setup: ## First-time setup after git clone
	go mod tidy
	@echo "✅ Setup complete."


check-cli-transport: ## Verify CLI runtime HTTP transport consistency (clihttp)
	@./scripts/check_cli_transport.sh


LUA_CONFIG_SOURCES := $(wildcard configs/lua/*.lua)

lua: ## Syntax-check production Lua configs under configs/lua/
	@command -v luajit >/dev/null 2>&1 || { echo "❌ luajit is required for 'make lua' but was not found in PATH."; exit 1; }
	@[ -n "$(LUA_CONFIG_SOURCES)" ] || { echo "❌ No Lua config files found at configs/lua/*.lua"; exit 1; }
	@echo "→ Validating Lua syntax for production configs (via luajit; cfm-edge embeds LuaJIT, not standalone Lua 5.1):"
	@printf '%s\n' $(LUA_CONFIG_SOURCES)
	@for f in $(LUA_CONFIG_SOURCES); do \
		echo "Checking $$f"; \
		luajit -bl "$$f" >/dev/null || exit $$?; \
	done
	@echo "✅ Lua syntax checks passed."

LUA_TESTS := $(wildcard scripts/tests/*_test.lua)

JS_TESTS := $(shell find internal/webui/static/assets -type f \( -name '*.test.js' -o -name '*.test.cjs' \) 2>/dev/null | sort)

test-js: ## Run cfm-admin JS unit tests (internal/webui/static/assets/**/*.test.{js,cjs}) with node --test
	@command -v node >/dev/null 2>&1 || { echo "❌ node is required for 'make test-js' but was not found in PATH."; exit 1; }
	@[ -n "$(JS_TESTS)" ] || { echo "❌ No JS tests found under internal/webui/static/assets/"; exit 1; }
	@echo "→ Running JS tests (node --test, $(words $(JS_TESTS)) files):"
	@node --test $(JS_TESTS)

test-lua: ## Run Lua unit tests under scripts/tests/*_test.lua
	@command -v luajit >/dev/null 2>&1 || { echo "❌ luajit is required for 'make test-lua' but was not found in PATH."; exit 1; }
	@[ -n "$(LUA_TESTS)" ] || { echo "❌ No Lua tests found at scripts/tests/*_test.lua"; exit 1; }
	@echo "→ Running Lua tests:"
	@failed=0; for f in $(LUA_TESTS); do \
		echo "  $$f"; \
		luajit "$$f" || failed=$$((failed + 1)); \
	done; \
	if [ $$failed -gt 0 ]; then \
		echo "❌ $$failed Lua test file(s) failed."; exit 1; \
	else \
		echo "✅ Lua tests passed."; \
	fi

waf-modes: ## Write the WAF's modes (cfm_waf_modes.lua, waf_modes_gen.go) from configs/cfm-waf.rules, the one place to change them
	go test ./internal/webdetector -run TestWAFModesAreTheRulesFiles -count=1 -update-waf-modes

waf-corpus: ## Run BlazeHTTP's labelled corpus through the in-path WAF (fetches it; ARGS="--out f.tsv --baseline g.tsv")
	@scripts/waf_corpus/blazehttp.sh $(ARGS)

waf-corpus-gotestwaf: ## Run GoTestWAF's evasion cases (encoders x placeholders) through the in-path WAF (fetches + exports once; needs go)
	@scripts/waf_corpus/gotestwaf.sh $(ARGS)

update: ## Update all dependencies
	@echo "🔍 Checking for module updates..."
	go list -m -u all | grep -E '\[|\.'
	go get -u ./...
	go mod tidy
	@echo "✅ Dependencies updated."

# -------------------------------
# Build
# -------------------------------
# Pre-build guard: cross-check the bpf2go-generated Go bindings in
# internal/lsm/cfmlsm_*_bpfel.go against the .o files they //go:embed.
# Pure Go (no clang dependency), runs in milliseconds. Refuses to
# build if cfmlsm.bpf.c was edited but the .o was never regenerated
# (or vice versa) — the failure mode that produced the runtime error
# `field CfmCred003: unknown program cfm_cred003` after PR #863.
verify-bpf-bindings: ## Verify embedded .o matches the bpf2go Go bindings (catches stale BPF bytecode)
	@echo "→ Verifying internal/lsm/cfmlsm_*_bpfel.{go,o} are in sync"
	@go run ./scripts/verify-bpf-bindings

build: verify-bpf-bindings ## Build the binary into ./bin/
	@mkdir -p $(BIN_DIR)
	@echo "→ Building for $(GOOS)/$(GOARCH) (GOAMD64=$(GOAMD64), CGO_ENABLED=$(CGO_ENABLED))"
	env -u GOAMD64 \
	GOOS=$(GOOS) GOARCH=$(GOARCH) GOAMD64=$(GOAMD64) CGO_ENABLED=$(CGO_ENABLED) \
	go build -a \
		-tags netgo,osusergo \
		-ldflags "-X 'main.Version=$(BUILD_DATE)' -X 'main.BuildTime=$(BUILD_TIME)'" \
		-o $(BINARY) ./$(MAIN_DIR)
	@echo "✅ Built: $(BINARY)"

bpf: ## Regenerate cfm-lsm BPF objects (contributors only; needs clang + libbpf-dev)
	@command -v clang >/dev/null 2>&1 || { \
	  echo "✗ clang not found."; \
	  echo "    Debian/Ubuntu:           apt install clang"; \
	  echo "    EL10 (Alma/Rocky/CS10):  dnf install epel-release && dnf install clang18"; \
	  echo "    EL9  (Alma/Rocky/CS9):   dnf install epel-release && dnf install clang"; \
	  exit 1; }
	@test -f /usr/include/bpf/bpf_helpers.h \
	  || test -f /usr/include/x86_64-linux-gnu/bpf/bpf_helpers.h \
	  || { echo "✗ libbpf headers missing."; \
	       echo "    Debian/Ubuntu: apt install libbpf-dev"; \
	       echo "    EL9 / EL10:    dnf config-manager --set-enabled crb && dnf install libbpf-devel"; \
	       exit 1; }
	@echo "→ Regenerating cfm-lsm BPF objects via bpf2go"
	go generate ./internal/lsm/...
	@echo "✅ BPF objects regenerated. Review the diff:"
	@echo "    git status -- internal/lsm/cfmlsm_*.o internal/lsm/cfmlsm_*.go"
	@echo "    git diff   -- internal/lsm/cfmlsm_*.go"
	@echo "Commit the regenerated artifacts alongside your .bpf.c changes so"
	@echo "downstream builds (go build, deb, rpm) keep working without clang."

run: build ## Run the application
	@./$(BINARY)

# -------------------------------
# Clean
# -------------------------------
# Καθαρίζει το binary και τα staged package payload directories
clean:
	@test -n "$(PKGROOT)" && test "$(PKGROOT)" != "/"
	@rm -f "$(BINARY)"
	@rm -rf "$(PKGROOT)/DEBIAN"
	@rm -rf "$(PKGROOT)/etc"
	@rm -rf "$(PKGROOT)/usr"
	@rm -rf "$(PKGROOT)/lib"
	@rm -rf "$(PKGROOT)/var/lib/cfm/lua"
	@rm -f  "$(PKGROOT)/LICENSE"
	@rm -rf "$(PKGROOT)/usr/share/doc/cfm"
	@echo "🧹 Cleaned: $(BINARY), staged package payload under $(PKGROOT)"

# Καθαρίζει DEB artifacts (deb πακέτα + staging)
clean-deb:
	@rm -rf build/deb
	@rm -f  build/*.deb build/deb/*.deb build/deb/*/*.deb
	@# προαιρετικά: καθάρισε και ό,τι deb έμεινε κάπου αλλού
	@find build -maxdepth 2 -type f -name '*.deb' -delete 2>/dev/null || true
	@echo "🧹 Cleaned: deb artifacts"

# Καθαρίζει RPM artifacts αλλά ΔΕΝ αγγίζει SPECS/
clean-rpm:
	@rm -rf packaging/rpm/BUILD packaging/rpm/BUILDROOT
	@rm -rf packaging/rpm/RPMS packaging/rpm/SRPMS packaging/rpm/SOURCES
	@# αν έχεις αλλάξει το ARCH folder name, σβήσ’ τα όλα:
	@find packaging/rpm -type f -name '*.rpm' -delete 2>/dev/null || true
	@echo "🧹 Cleaned: rpm artifacts (kept SPECS/)"

# Πλήρες cleanup (ό,τι κάνει το clean + deb + rpm)
distclean: clean clean-deb clean-rpm
	@echo "🧨 Distclean done"



# -------------------------------
# Git helper
# -------------------------------
git: ## Commit + push με προσαρμοσμένο μήνυμα
	@read -p "Enter commit message: " MSG && \
	git add . && \
	git commit -m "$$MSG" && \
	git push


deb: build
	@echo "PKGROOT=[$(PKGROOT)] OUTDIR=[$(OUTDIR)]"
	@test -n "$(PKGROOT)" && test -n "$(OUTDIR)"
	@rm -rf "$(PKGROOT)" && mkdir -p "$(PKGROOT)/DEBIAN" \
		"$(PKGROOT)/usr/bin" \
		"$(PKGROOT)/lib/systemd/system" \
		"$(PKGROOT)/usr/share/cfm/configs" \
		"$(PKGROOT)/usr/share/cfm/scripts" \
		"$(PKGROOT)/usr/share/cfm/plugins" \
		"$(PKGROOT)/usr/share/doc/cfm" \
		"$(PKGROOT)/var/lib/cfm/lua" \
		"$(PKGROOT)/etc/cfm" \
		"$(OUTDIR)"
	@chmod 0700 "$(PKGROOT)/etc/cfm"

	# copy DEBIAN metadata/scripts
	@cp -a "$(DEB_SRC)/." "$(PKGROOT)/DEBIAN/"
	@sed -i "s/^Version:.*/Version: $(VERSION)-1/" "$(PKGROOT)/DEBIAN/control"

	# payload
	@install -m0755 "$(BIN)" "$(PKGROOT)/usr/bin/cfm"
	@install -m0644 LICENSE "$(PKGROOT)/usr/share/doc/cfm/LICENSE"
	@install -m0644 NOTICE "$(PKGROOT)/usr/share/doc/cfm/NOTICE"
	@install -m0644 LICENSES/GPL-2.0-only.txt "$(PKGROOT)/usr/share/doc/cfm/GPL-2.0-only.txt"
	@install -m0644 LICENSES/Unicode-3.0.txt "$(PKGROOT)/usr/share/doc/cfm/Unicode-3.0.txt"
	@install -m0640 "$(CONFIG_DIR)/cfm.service"   "$(PKGROOT)/lib/systemd/system/cfm.service"
	# /etc/cfm is seeded by postinst from /usr/share/cfm/configs/ (the list:
	# packaging/etc-cfm-files.list), never shipped there: a dpkg conffile stops
	# an upgrade to ask, which apt -y cannot answer and unattended-upgrades skips.
	@install -m0644 packaging/etc-cfm-files.list "$(PKGROOT)/usr/share/cfm/etc-cfm-files.list"

	@rsync -a --delete --exclude "lua/" "$(CONFIG_DIR)/" "$(PKGROOT)/usr/share/cfm/configs/"
	@rsync -a --delete "$(CONFIG_DIR)/lua/" "$(PKGROOT)/var/lib/cfm/lua/"
	@rsync -a --delete --exclude "__pycache__/" "$(SCRIPTS_DIR)/" "$(PKGROOT)/usr/share/cfm/scripts/"
	@rsync -a --delete "$(PLUGINS_DIR)/" "$(PKGROOT)/usr/share/cfm/plugins/"
	# executables
	@chmod 0755 "$(PKGROOT)/DEBIAN/preinst" "$(PKGROOT)/DEBIAN/postinst" "$(PKGROOT)/DEBIAN/prerm" "$(PKGROOT)/DEBIAN/postrm" 2>/dev/null || true

	# build artifact -> build/deb/
	@fakeroot dpkg-deb --build "$(PKGROOT)" "$(OUTDIR)/cfm_$(VERSION)-1_$(ARCH).deb"
	@echo "📦 Built: $(OUTDIR)/cfm_$(VERSION)-1_$(ARCH).deb"





stage-pkgroot: build
	@echo "→ Staging into $(PKGROOT)"
	# the .deb's license copy; the rpm ships its own under /usr/share/licenses
	@rm -rf $(PKGROOT)/usr/share/doc/cfm
	# the .deb's /etc/cfm seed list (its postinst reads it); the rpm seeds with
	# %config(noreplace) and owns no such file, so a `make deb` before `make rpm`
	# (one PKGROOT) failed the rpm on an unpackaged file
	@rm -f $(PKGROOT)/usr/share/cfm/etc-cfm-files.list
	# binary
	@mkdir -p $(PKGROOT)/usr/bin
	@cp -f $(BINARY) $(PKGROOT)/usr/bin/cfm
	# configs
	@mkdir -p $(PKGROOT)/etc/cfm
	@[ -f $(PKGROOT)/etc/cfm/cfm.conf ]       || cp -f $(CONFIG_DIR)/cfm.conf       $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/detectors.conf ]       || cp -f $(CONFIG_DIR)/detectors.conf       $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/kernsec.conf ]         || install -m0600 $(CONFIG_DIR)/kernsec.conf        $(PKGROOT)/etc/cfm/kernsec.conf
	@chmod go-rwx $(PKGROOT)/etc/cfm/kernsec.conf
	@[ -f $(PKGROOT)/etc/cfm/lsm.conf ]             || install -m0600 $(CONFIG_DIR)/lsm.conf            $(PKGROOT)/etc/cfm/lsm.conf
	@chmod go-rwx $(PKGROOT)/etc/cfm/lsm.conf
	@[ -f $(PKGROOT)/etc/cfm/notify.conf ]       || cp -f $(CONFIG_DIR)/notify.conf       $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.allow ]      || cp -f $(CONFIG_DIR)/cfm.allow      $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.deny ]       || cp -f $(CONFIG_DIR)/cfm.deny       $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.blocklists ] || cp -f $(CONFIG_DIR)/cfm.blocklists $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.ignore ] || cp -f $(CONFIG_DIR)/cfm.ignore $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.dnat_bypass ] || cp -f $(CONFIG_DIR)/cfm.dnat_bypass $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.dnat_cpanel_bypass ] || cp -f $(CONFIG_DIR)/cfm.dnat_cpanel_bypass $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm.dyndns ]     || cp -f $(CONFIG_DIR)/cfm.dyndns     $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/cfm-admin.htpasswd ] || cp -f $(CONFIG_DIR)/cfm-admin.htpasswd $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/webdetector_malpaths.txt ]       || cp -f $(CONFIG_DIR)/webdetector_malpaths.txt       $(PKGROOT)/etc/cfm/
	@[ -f $(PKGROOT)/etc/cfm/webdetector_challenge_exclude.txt ]       || cp -f $(CONFIG_DIR)/webdetector_challenge_exclude.txt       $(PKGROOT)/etc/cfm/


	# === ship ALL example configs ===
	@mkdir -p $(PKGROOT)/usr/share/cfm/configs
	@mkdir -p $(PKGROOT)/var/lib/cfm/lua
	@rsync -a --delete --exclude "lua/" "$(CONFIG_DIR)/" "$(PKGROOT)/usr/share/cfm/configs/"
	@rsync -a --delete "$(CONFIG_DIR)/lua/" "$(PKGROOT)/var/lib/cfm/lua/"
	@mkdir -p $(PKGROOT)/usr/share/cfm/scripts
	@rsync -a --delete --exclude "__pycache__/" "$(SCRIPTS_DIR)/" "$(PKGROOT)/usr/share/cfm/scripts/"
	@mkdir -p $(PKGROOT)/usr/share/cfm/plugins
	@rsync -a --delete "$(PLUGINS_DIR)/" "$(PKGROOT)/usr/share/cfm/plugins/"

	# systemd unit (RPM-friendly path)
	@mkdir -p $(PKGROOT)/usr/lib/systemd/system
	@cp -f $(CONFIG_DIR)/cfm.service $(PKGROOT)/usr/lib/systemd/system/cfm.service


rpm_prep_dirs:
	@mkdir -p $(RPMTOP)/{BUILD,BUILDROOT,RPMS,SRPMS,SPECS,SOURCES}

.PHONY: stage-rpm
stage-rpm: stage-pkgroot
	@echo "→ Staging RPM systemd unit"
	@mkdir -p $(PKGROOT)/usr/lib/systemd/system
	@cp -f $(CONFIG_DIR)/cfm.service $(PKGROOT)/usr/lib/systemd/system/cfm.service



# --- RPM (.rpm) --- (μόνο η τελευταία γραμμή αλλάζει)
rpm: rpm_prep_dirs stage-rpm ## Δημιουργεί .rpm
	@# The spec-comment macro trap only bites on EL, i.e. here at release time
	@# and not on ubuntu CI — so check it on the build host too, not just in CI.
	@./scripts/tests/check_rpm_spec_macros.sh
	@echo "→ Creating RPM package: cfm-$(RPM_VERSION)-$(RPM_RELEASE)"
	@# SOURCE_DATE_EPOCH = now (unless the caller set one): EL10 rpmbuild clamps
	@# every packaged file's mtime to it, and when it is unset derives it from
	@# the newest %changelog entry — which is how a stale entry once dated most
	@# files "May 4". Set here it clamps nothing staged before the build, so
	@# files keep their real mtimes (as on EL8/9 and in the .deb, which don't
	@# clamp).
	@SOURCE_DATE_EPOCH="$${SOURCE_DATE_EPOCH:-$$(date -u +%s)}" rpmbuild \
	  --define "_topdir $(CURDIR)/$(RPMTOP)" \
	  --define "cfm_version $(RPM_VERSION)" \
	  --define "cfm_release $(RPM_RELEASE)" \
	  $(if $(RPM_CHANGELOG_DATE),--define "cfm_changelog_date $(RPM_CHANGELOG_DATE)") \
	  --define "_binary_payload w9.gzdio" \
	  --define "debug_package %{nil}" \
	  --define "pkgroot $(CURDIR)/$(PKGROOT)" \
	  --define "projectroot $(CURDIR)" \
	  --buildroot "$(CURDIR)/$(RPMTOP)/BUILDROOT" \
	  --target $(RPM_ARCH) \
	  -bb $(SPECFILE)
	@echo "✅ RPMs under: $(RPMTOP)/RPMS/$(RPM_ARCH)"




# --- Sync both DEB & RPM to remote repo ---
.PHONY: sync
sync:
	@set -euo pipefail; \
	DEB_FILE="$$(ls -1t build/deb/cfm_*_amd64.deb | head -n1)"; \
	RPM_FILE="$$(ls -1t packaging/rpm/RPMS/*/cfm-*.rpm | head -n1)"; \
	[ -n "$$DEB_FILE" ] || { echo "❌ No .deb package found in build/deb"; exit 1; }; \
	[ -n "$$RPM_FILE" ] || { echo "❌ No .rpm package found in packaging/rpm/RPMS"; exit 1; }; \
	echo "🌐 Syncing to $(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)"; \
	$(SSH_CMD) $(REMOTE_USER)@$(REMOTE_HOST) "mkdir -p $(REMOTE_DIR)/deb $(REMOTE_DIR)/rpm"; \
	echo "→ Upload: $$DEB_FILE -> $(REMOTE_DIR)/deb/"; \
	rsync $(RSYNC_FLAGS) -e "$(SSH_CMD)" "$$DEB_FILE" "$(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)/deb/"; \
	echo "→ Upload: $$RPM_FILE -> $(REMOTE_DIR)/rpm/"; \
	rsync $(RSYNC_FLAGS) -e "$(SSH_CMD)" "$$RPM_FILE" "$(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)/rpm/"; \
	echo "→ Upload: checksums.txt -> $(REMOTE_DIR)/"; \
	if [ -f build/checksums.txt ]; then \
	  rsync $(RSYNC_FLAGS) -e "$(SSH_CMD)" build/checksums.txt "$(REMOTE_USER)@$(REMOTE_HOST):$(REMOTE_DIR)/"; \
	fi; \
	echo "✅ Remote sync complete."




.PHONY: release

# at top (or before recipe)
GH := gh

# Release path always regenerates BPF bytecode before packaging so a
# contributor's local oversight (editing cfmlsm.bpf.c without committing
# the refreshed .o) can never reach a published .deb/.rpm. The
# verify-bpf-bindings guard wired into `build:` will then re-validate
# the freshly-regenerated .o against the Go bindings as a sanity check.
# Requires clang + libbpf-devel on the release host (see `make bpf`).
.PHONY: changelog
# Stamp CHANGELOG.md: move [Unreleased] under today's UTC date. Run
# automatically by `release`; also available standalone. Idempotent.
changelog:
	@scripts/stamp-changelog.sh $(REL_DATE)

# Refresh configs/challenge_waf_bypass.conf (crawler + CDN ranges: Google, Bing,
# QUIC.cloud, ...) from the live feeds, so every package ships fresh ranges
# instead of whatever was last committed by hand. Run FIRST by `release`
# (before deb/rpm copy configs/ into the package); also available standalone.
#
# Never blocks a release: the generator is fail-safe and runs --strict here
# (each feed is retried; if one still fails, NOTHING is written — a partial
# list would silently drop that feed's ranges, e.g. every DuckDuckBot IP — and
# the last-good file ships; exit 2 = refused as too small, too large, or an
# address-space jump past the growth guard — a poisoned feed — same), so
# only a warning is printed. What DOES block is the offline validator
# (bypass_list_test.py, what check_bypass_list.sh runs in CI) failing on the
# file about to be packaged, or no Python >= 3.9 to run it (a guardrail that
# cannot run must fail, CLAUDE.md §5). The generator and validator need 3.9
# (str.removeprefix; EL8's python3 is 3.6), so the newest python3.x on PATH is
# used. BYPASS_REFRESH=0 skips both, for an offline build — and then the
# release commit leaves the file out, so an unvalidated local edit is never
# committed. BYPASS_TIMEOUT (default 300 s) caps the fetch: 14 feeds x 3
# attempts x 30 s could otherwise hold a release ~20 min on a host whose
# outbound traffic is silently dropped. --foreground keeps Ctrl-C working
# (without it timeout moves python out of the terminal's process group).
#
# Ordering: deb and stage-pkgroot copy configs/ into the package, so under
# `make -j release` they must wait for the refresh. The order-only
# prerequisite below applies only when `release` is a goal, so a plain
# `make deb` never hits the network.
BYPASS_REFRESH ?= 1
BYPASS_TIMEOUT ?= 300
ifneq ($(filter release,$(MAKECMDGOALS)),)
deb stage-pkgroot: | bypass-list trusted-proxies ai-fetchers
endif
.PHONY: bypass-list
bypass-list: ## Refresh challenge_waf_bypass.conf from the crawler/CDN feeds
	@set -u; \
	if [ "$(BYPASS_REFRESH)" = "0" ]; then \
	  echo "⏭️  BYPASS_REFRESH=0 — packaging challenge_waf_bypass.conf as-is (not refreshed, not validated)"; \
	  exit 0; \
	fi; \
	PY="$$(./scripts/tests/check_bypass_list.sh --which-python)" || { \
	  echo "   Install one (EL8: dnf install python39), or run with BYPASS_REFRESH=0 to package it unchecked."; \
	  exit 1; \
	}; \
	echo "🌐 Refreshing challenge_waf_bypass.conf ($$PY)..."; \
	TO=""; command -v timeout >/dev/null 2>&1 && TO="timeout --foreground $(BYPASS_TIMEOUT)"; \
	PYTHONDONTWRITEBYTECODE=1 $$TO "$$PY" scripts/build_bypass_list.py --strict; rc=$$?; \
	case "$$rc" in \
	  0) echo "✅ bypass list refreshed." ;; \
	  1) echo "⚠️  bypass refresh: no feed answered (network?) or the generator crashed — keeping the last-good file." ;; \
	  2) echo "⚠️  bypass refresh refused: too few/many prefixes, or the address space grew past the growth guard (poisoned feed? a reviewed manual run can pass --allow-growth) — keeping the last-good file." ;; \
	  3) echo "⚠️  bypass refresh: a feed failed, came back empty or shrank by over half — keeping the last-good file, not a partial one (a reviewed manual run without --strict accepts a real drop)." ;; \
	  124) echo "⚠️  bypass refresh timed out after $(BYPASS_TIMEOUT)s — keeping the last-good file." ;; \
	  *) echo "⚠️  bypass refresh failed (exit $$rc) — keeping the last-good file." ;; \
	esac; \
	rm -f configs/.challenge_waf_bypass.*.tmp; rm -rf scripts/__pycache__ scripts/tests/__pycache__; \
	if [ "$$rc" != 0 ]; then \
	  echo "   ⚠️  The shipped list is still the one $$(sed -n 's/^# Generated at: \(.\{10\}\).*/\1/p' configs/challenge_waf_bypass.conf | head -n1). If this repeats every release, fix the feed (scripts/build_bypass_list.py SOURCES)."; \
	fi; \
	BYPASS_PYTHON="$$PY" ./scripts/tests/check_bypass_list.sh || { echo "❌ challenge_waf_bypass.conf failed validation — not packaging it"; exit 1; }

# Refresh configs/trusted_proxies.conf (the Cloudflare ranges the edge trusts
# to name the client via CF-Connecting-IP) from Cloudflare's API, the same way:
# fail-safe (a failed fetch, a malformed answer, a count out of bounds or the
# address space doubling/halving, or a range count halving, keeps the last-good file, with a warning), and
# unchanged ranges leave the file untouched. BYPASS_REFRESH=0 skips it too (one
# switch for "no network refresh"). check_bypass_list.sh validates both
# generated files; it is re-run here so the refreshed one is what gets
# validated before packaging.
.PHONY: trusted-proxies
trusted-proxies: ## Refresh trusted_proxies.conf from Cloudflare's published ranges
	@set -u; \
	if [ "$(BYPASS_REFRESH)" = "0" ]; then \
	  echo "⏭️  BYPASS_REFRESH=0 — packaging trusted_proxies.conf as-is (not refreshed)"; \
	  exit 0; \
	fi; \
	PY="$$(./scripts/tests/check_bypass_list.sh --which-python)" || exit 1; \
	echo "🌐 Refreshing trusted_proxies.conf from Cloudflare ($$PY)..."; \
	TO=""; command -v timeout >/dev/null 2>&1 && TO="timeout --foreground 120"; \
	PYTHONDONTWRITEBYTECODE=1 $$TO "$$PY" scripts/build_trusted_proxies.py; rc=$$?; \
	case "$$rc" in \
	  0) echo "✅ trusted_proxies.conf up to date." ;; \
	  1) echo "⚠️  trusted_proxies refresh: no JSON answer from Cloudflare's API (network? captive portal?) — keeping the last-good file." ;; \
	  2) echo "⚠️  trusted_proxies refresh refused: an unusable range in the answer, a count out of bounds or halved, or the address space doubled/halved — keeping the last-good file. If Cloudflare really changed that much: review the answer, then run scripts/build_trusted_proxies.py --force (it skips only the halving/doubling guards)." ;; \
	  124) echo "⚠️  trusted_proxies refresh timed out — keeping the last-good file." ;; \
	  *) echo "⚠️  trusted_proxies refresh failed (exit $$rc) — keeping the last-good file." ;; \
	esac; \
	rm -f configs/.trusted_proxies.*.tmp; rm -rf scripts/__pycache__ scripts/tests/__pycache__; \
	vout="$$(BYPASS_PYTHON="$$PY" ./scripts/tests/check_bypass_list.sh 2>&1)" || { printf '%s\n' "$$vout"; echo "❌ trusted_proxies.conf / bypass list failed validation — not packaging them"; exit 1; }

# Refresh configs/challenge_exclude_ai.txt (challenge-exclude rules for the AI
# crawlers and fetchers: OpenAI, Perplexity and Anthropic's published ranges,
# each paired with its bot's UA) the same way: fail-safe (one source that
# fails, answers an unexpected shape or trips a bound keeps the last-good
# file, with a warning), unchanged ranges leave the file untouched, and
# BYPASS_REFRESH=0 skips it. check_bypass_list.sh validates it with the others.
.PHONY: ai-fetchers
ai-fetchers: ## Refresh challenge_exclude_ai.txt from the AI operators' published ranges
	@set -u; \
	if [ "$(BYPASS_REFRESH)" = "0" ]; then \
	  echo "⏭️  BYPASS_REFRESH=0 — packaging challenge_exclude_ai.txt as-is (not refreshed)"; \
	  exit 0; \
	fi; \
	PY="$$(./scripts/tests/check_bypass_list.sh --which-python)" || exit 1; \
	echo "🌐 Refreshing challenge_exclude_ai.txt from OpenAI / Perplexity / Anthropic ($$PY)..."; \
	TO=""; command -v timeout >/dev/null 2>&1 && TO="timeout --foreground 300"; \
	PYTHONDONTWRITEBYTECODE=1 $$TO "$$PY" scripts/build_ai_fetchers.py; rc=$$?; \
	case "$$rc" in \
	  0) echo "✅ challenge_exclude_ai.txt up to date." ;; \
	  1) echo "⚠️  AI fetchers refresh: a source did not answer or did not parse (network? moved?) — keeping the last-good file." ;; \
	  2) echo "⚠️  AI fetchers refresh refused: an unusable range, a count out of bounds, a halved list or a doubled address space — keeping the last-good file. If an operator really changed that much: review it, then run scripts/build_ai_fetchers.py --force (it skips only the shrink/space guards)." ;; \
	  124) echo "⚠️  AI fetchers refresh timed out — keeping the last-good file." ;; \
	  *) echo "⚠️  AI fetchers refresh failed (exit $$rc) — keeping the last-good file." ;; \
	esac; \
	rm -f configs/.challenge_exclude_ai.*.tmp; rm -rf scripts/__pycache__ scripts/tests/__pycache__; \
	vout="$$(BYPASS_PYTHON="$$PY" ./scripts/tests/check_bypass_list.sh 2>&1)" || { printf '%s\n' "$$vout"; echo "❌ challenge_exclude_ai.txt / bypass list failed validation — not packaging them"; exit 1; }

# `make release` recompiles the BPF objects, and the release host's clang does
# not write the committed bytes, so every release left the tree dirty and the
# next `git pull` refused to run. Put the committed objects back once the
# packages are built, but only while the BPF sources and Go bindings match
# HEAD: then the .o differ by compiler alone. Otherwise they are kept.
BPF_OBJS := internal/lsm/cfmlsm_x86_bpfel.o internal/lsm/cfmlsm_arm64_bpfel.o
BPF_SRCS := internal/lsm/bpf internal/lsm/bpf_generate.go internal/lsm/cfmlsm_x86_bpfel.go internal/lsm/cfmlsm_arm64_bpfel.go
.PHONY: restore-bpf-objs
restore-bpf-objs:
	@git rev-parse --git-dir >/dev/null 2>&1 || exit 0; \
	if git diff --quiet HEAD -- $(BPF_OBJS); then exit 0; fi; \
	src="$$(git status --porcelain -- $(BPF_SRCS))" || { echo "⚠️  git status failed — recompiled BPF objects left in the tree."; exit 0; }; \
	if [ -n "$$src" ]; then \
	  echo "⚠️  BPF sources or bindings differ from HEAD — recompiled objects kept; commit them together:"; echo "$$src"; \
	elif git checkout -q HEAD -- $(BPF_OBJS); then \
	  echo "🧹 Committed BPF objects restored (the packages carry the recompiled ones)."; \
	else \
	  echo "⚠️  could not restore $(BPF_OBJS) — git pull will ask for a stash."; \
	fi

# release flow: (0) `bypass-list`, `trusted-proxies` and `ai-fetchers` refresh
# configs/challenge_waf_bypass.conf, configs/trusted_proxies.conf and
# configs/challenge_exclude_ai.txt before
# deb/rpm package them; (1) stamp CHANGELOG for today's UTC date; (2)
# commit & push ONLY CHANGELOG.md + those three files — never the whole tree,
# since a release host usually has built binaries / compiled BPF objects sitting
# in the working dir that must not be committed; (3) create + publish a tag-only GitHub release (title +
# CHANGELOG notes, NO .deb/.rpm assets; packages ship via `make sync`). Steps 2 and 3
# are each ONE self-contained shell segment — do NOT add a bare `#` comment line
# inside them: a comment without a trailing backslash ends the segment, so the
# shell vars (DEB_FILE/RPM_FILE/REPO/NOTES_FILE) set above it silently vanish and the rest
# runs without `set -e`. (That exact trap masked a broken gh-release publish.)
release: bypass-list trusted-proxies ai-fetchers bpf deb rpm
	@$(MAKE) --no-print-directory restore-bpf-objs
	@scripts/stamp-changelog.sh $(REL_DATE)
	@set -uo pipefail; \
	REL_FILES="CHANGELOG.md"; \
	if [ "$(BYPASS_REFRESH)" != "0" ]; then REL_FILES="$$REL_FILES configs/challenge_waf_bypass.conf configs/trusted_proxies.conf configs/challenge_exclude_ai.txt"; fi; \
	if git rev-parse --git-dir >/dev/null 2>&1 && [ -n "$$(git status --porcelain -- $$REL_FILES)" ]; then \
	  echo "📝 Committing $$REL_FILES (only) for $(REL_DATE)..."; \
	  MSG="changelog: stamp $(REL_DATE) release"; \
	  if [ -n "$$(git status --porcelain -- configs/challenge_waf_bypass.conf)" ] && [ "$(BYPASS_REFRESH)" != "0" ]; then MSG="$$MSG + refresh bypass list"; fi; \
	  if [ -n "$$(git status --porcelain -- configs/trusted_proxies.conf)" ] && [ "$(BYPASS_REFRESH)" != "0" ]; then MSG="$$MSG + refresh Cloudflare trusted_proxies"; fi; \
	  if [ -n "$$(git status --porcelain -- configs/challenge_exclude_ai.txt)" ] && [ "$(BYPASS_REFRESH)" != "0" ]; then MSG="$$MSG + refresh AI fetcher ranges"; fi; \
	  if git commit -q -m "$$MSG" -- $$REL_FILES; then \
	    branch="$$(git rev-parse --abbrev-ref HEAD)"; \
	    if [ "$$branch" = "HEAD" ]; then \
	      echo "⚠️  detached HEAD — $$REL_FILES committed locally, not pushed."; \
	    elif git push origin "HEAD:$$branch"; then \
	      echo "✅ $$REL_FILES committed & pushed to $$branch."; \
	    else \
	      echo "⚠️  push failed — commit is local; run: git push origin HEAD:$$branch"; \
	    fi; \
	  else \
	    echo "⚠️  git commit failed — $$REL_FILES updated but not committed."; \
	  fi; \
	else \
	  echo "📝 $$REL_FILES unchanged since HEAD — nothing to commit."; \
	fi
	@set -euo pipefail; \
	echo "🔐 Checking GitHub auth..."; \
	$(GH) auth status -h github.com >/dev/null || { echo "Run: gh auth login"; exit 1; }; \
	DEB_FILE="$$(ls -1t build/deb/cfm_*_amd64.deb | head -n1)"; \
	RPM_FILE="$$(ls -1t packaging/rpm/RPMS/*/cfm-*.rpm | head -n1)"; \
	[ -n "$$DEB_FILE" ] || { echo "No .deb package found in build/deb"; exit 1; }; \
	[ -n "$$RPM_FILE" ] || { echo "No .rpm package found in packaging/rpm/RPMS"; exit 1; }; \
	echo "📦 DEB=$$DEB_FILE"; echo "📦 RPM=$$RPM_FILE"; \
	sha256sum "$$DEB_FILE" "$$RPM_FILE" > build/checksums.txt; \
	REPO="chrismfz/cfm"; \
	NOTES_FILE="$$(mktemp)"; \
	scripts/release-notes.sh $(REL_DATE) > "$$NOTES_FILE"; \
	echo "🚀 Ensuring release $(TAG) exists..."; \
	if ! $(GH) release view "$(TAG)" --repo "$$REPO" >/dev/null 2>&1; then \
	  $(GH) release create "$(TAG)" \
	    --repo "$$REPO" \
	    --title "cfm $(TAG)" \
	    --notes-file "$$NOTES_FILE" \
	    --draft ; \
	  echo "✅ Created draft release $(TAG)."; \
	else \
	  echo "↻ Release $(TAG) already exists."; \
	fi; \
	rm -f "$$NOTES_FILE"; \
	echo "📣 Publishing release (tag + CHANGELOG notes; no .deb/.rpm assets — packages ship via 'make sync')..."; \
	$(GH) release edit "$(TAG)" --repo "$$REPO" --draft=false ; \
	echo "✅ Release $(TAG) published."
