.PHONY: build build-install build-bot test vet lint format format-check tidy install bot-cert relay-logs verify-relay benchmark-relay verify-miniapp build-linux-amd64 build-install-linux-amd64 build-bot-linux-amd64 build-linux-arm64 build-install-linux-arm64 build-bot-linux-arm64 release-dist clean harness-check generate-db

BINARY=ultra-relay
INSTALL_BINARY=ultra-install
BOT_BINARY=ultra-bot

# Pin tool versions here; CI invokes these same Make targets.
GOIMPORTS_PKG=golang.org/x/tools/cmd/goimports@v0.54.0
GOLINES_PKG=github.com/segmentio/golines@v0.13.0
GOLANGCI_LINT_VERSION=v2.16.0
SQLC_VERSION=v1.31.1

build:
	CGO_ENABLED=0 go build -trimpath -o $(BINARY) ./cmd/ultra-relay

build-install:
	CGO_ENABLED=0 go build -trimpath -o $(INSTALL_BINARY) ./cmd/ultra-install

build-bot:
	CGO_ENABLED=0 go build -trimpath -o $(BOT_BINARY) ./cmd/ultra-bot

test:
	CGO_ENABLED=0 go test -timeout 20m ./...

.PHONY: dev-db-up dev-db-test dev-db-down
dev-db-up:
	bash scripts/dev-postgres.sh start

dev-db-test:
	DATABASE_URL="postgres://$$(id -un)@127.0.0.1:55432/ultra_test?sslmode=disable" go test ./internal/db

dev-db-down:
	bash scripts/dev-postgres.sh stop

generate-db:
	go run github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION) generate

harness-check:
	go run ./tools/harnesscheck

vet:
	go vet ./...

format:
	python3 scripts/generate-ansible-ssh-policy.py
	@echo "Running goimports..."
	rg --files -0 -g '*.go' | xargs -0 -r go run $(GOIMPORTS_PKG) -w
	@echo "Running gofmt -s..."
	rg --files -0 -g '*.go' | xargs -0 -r gofmt -s -w
	@echo "Running golines..."
	rg --files -0 -g '*.go' | xargs -0 -r go run $(GOLINES_PKG) --max-len=140 -w

tidy:
	go mod tidy

format-check:
	$(MAKE) format
	git diff --exit-code

lint:
	@echo "Running golangci-lint ($(GOLANGCI_LINT_VERSION))..."
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run --timeout 5m ./...

install: build-install
	@bash "$(CURDIR)/scripts/install.sh"

# Получить (или обновить) TLS-сертификат для ultra-bot локально через acme.sh и загрузить на bridge.
# Требует DUCKDNS_TOKEN в .env и настроенного install.config (BOT_DOMAIN, BRIDGE_IP, BRIDGE_SSH_KEY).
bot-cert:
	@bash "$(CURDIR)/scripts/bot-cert.sh"

# Проверка DNS и HTTPS Mini App (BOT_DOMAIN → bridge, не exit). См. README «Домен для Mini App».
verify-miniapp:
	@bash "$(CURDIR)/scripts/verify-miniapp.sh" $(if $(INSTALL_CONFIG),-c '$(INSTALL_CONFIG)',)

# С journalctl: bridge + exit-ноды из install.config (MAIN_EXIT_IP).
# Недоступные exit пропускаются с WARNING; код выхода 1 только если недоступен bridge.
# Опции: SSH_USER, LINES, INSTALL_CONFIG, SINCE_RESTART=1 (-s).
relay-logs:
	@bash "$(CURDIR)/scripts/collect-relay-logs.sh" \
		$(if $(INSTALL_CONFIG),-c '$(INSTALL_CONFIG)',) \
		$(if $(SSH_USER),-u '$(SSH_USER)',) \
		$(if $(LINES),-n '$(LINES)',) \
		$(if $(filter 1 y Y yes true,$(SINCE_RESTART)),-s,) \
		$(if $(BRIDGE_IP),"$(BRIDGE_IP)",) \
		$(if $(MAIN_EXIT_IP),"$(MAIN_EXIT_IP)",)

# Интеграционная проверка (локальный xray + SOCKS). Нужен VERIFY_IP_URL. См. README.
# Опции: VERIFY_USER_UUID, VERIFY_SOCKS_PORT, VERIFY_IP_URL (передайте make … VAR=…).
verify-relay:
	@export VERIFY_USER_UUID="$(VERIFY_USER_UUID)"; \
	export VERIFY_IP_URL="$(VERIFY_IP_URL)"; \
	export VERIFY_SPLIT_ROUTING="$(VERIFY_SPLIT_ROUTING)"; \
	export VERIFY_PROBE_EXIT_URL="$(VERIFY_PROBE_EXIT_URL)"; \
	export VERIFY_PROBE_EXIT_PLAIN_URL="$(VERIFY_PROBE_EXIT_PLAIN_URL)"; \
	if [ -n "$(BRIDGE_IP)" ] && [ -n "$(MAIN_EXIT_IP)" ]; then \
		bash "$(CURDIR)/scripts/verify-relay.sh" \
			$(if $(SSH_USER),-u '$(SSH_USER)',) \
			$(if $(VERIFY_SOCKS_PORT),-p '$(VERIFY_SOCKS_PORT)',) \
			"$(BRIDGE_IP)" "$(MAIN_EXIT_IP)"; \
	else \
		bash "$(CURDIR)/scripts/verify-relay.sh" \
			$(if $(INSTALL_CONFIG),-c '$(INSTALL_CONFIG)',) \
			$(if $(SSH_USER),-u '$(SSH_USER)',) \
			$(if $(VERIFY_SOCKS_PORT),-p '$(VERIFY_SOCKS_PORT)',); \
	fi

# Read-only benchmark: локальный xray + SOCKS, /v1/health, bridge→exit TCP,
# exit direct vs WARP curl. Опции: BENCH_USER_UUID, BENCH_SOCKS_PORT,
# BENCH_DOWNLOAD_URL, BENCH_DOWNLOAD_URLS, BENCH_UPLOAD_URL, BENCH_UPLOAD_BYTES.
benchmark-relay:
	@export BENCH_USER_UUID="$(BENCH_USER_UUID)"; \
	export BENCH_DOWNLOAD_URL="$(BENCH_DOWNLOAD_URL)"; \
	export BENCH_DOWNLOAD_URLS="$(BENCH_DOWNLOAD_URLS)"; \
	export BENCH_UPLOAD_URL="$(BENCH_UPLOAD_URL)"; \
	export BENCH_UPLOAD_BYTES="$(BENCH_UPLOAD_BYTES)"; \
	export BENCH_IP_URL="$(BENCH_IP_URL)"; \
	export BENCH_SOCKS_PORT="$(BENCH_SOCKS_PORT)"; \
	bash "$(CURDIR)/scripts/benchmark-relay.sh" \
		$(if $(INSTALL_CONFIG),-c '$(INSTALL_CONFIG)',) \
		$(if $(SSH_USER),-u '$(SSH_USER)',) \
		$(if $(BENCH_SOCKS_PORT),-p '$(BENCH_SOCKS_PORT)',)

build-linux-amd64:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o $(BINARY)-linux-amd64 ./cmd/ultra-relay

build-install-linux-amd64:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o $(INSTALL_BINARY)-linux-amd64 ./cmd/ultra-install

build-bot-linux-amd64:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o $(BOT_BINARY)-linux-amd64 ./cmd/ultra-bot

build-linux-arm64:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o $(BINARY)-linux-arm64 ./cmd/ultra-relay

build-install-linux-arm64:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o $(INSTALL_BINARY)-linux-arm64 ./cmd/ultra-install

build-bot-linux-arm64:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o $(BOT_BINARY)-linux-arm64 ./cmd/ultra-bot

release-dist:
	python3 scripts/build-release.py

clean:
	@test "$$(pwd -P)" = "$$(cd -- "$$(dirname -- '$(abspath $(firstword $(MAKEFILE_LIST)))')" && pwd -P)" || { echo 'clean requires the Makefile directory as cwd' >&2; exit 1; }
	flock .release-publish.lock sh -ec 'rm -f ultra-relay ultra-relay-linux-amd64 ultra-relay-linux-arm64 \
	      ultra-install ultra-install-linux-amd64 ultra-install-linux-arm64 \
	      ultra-bot ultra-bot-linux-amd64 ultra-bot-linux-arm64 \
	      ultra-client ultra-bench ultra-client-linux-amd64 ultra-client-linux-arm64; \
	      if [ ! -L dist ]; then rm -f dist/release-manifest.json dist/release-manifest.json.minisig dist/checksums.txt.minisig dist/checksums.txt \
	        dist/ultra-relay-linux-amd64 dist/ultra-relay-linux-arm64 \
	        dist/ultra-install-linux-amd64 dist/ultra-install-linux-arm64 \
	        dist/ultra-bot-linux-amd64 dist/ultra-bot-linux-arm64 \
	        dist/ultra-client-linux-amd64 dist/ultra-client-linux-arm64 \
	        dist/ultra-recovery.tar.gz dist/ultra-ansible.tar.gz \
	        dist/ultra-ansible-runtime-linux-amd64.tar.gz dist/ultra-ansible-runtime-linux-arm64.tar.gz \
	        dist/mobile-bootstrap.sh dist/ssh-direct-socket.py; fi'

.PHONY: build-client
build-client:
	go build -o ultra-client ./cmd/ultra-client

.PHONY: build-bench
build-bench:
	go build -o ultra-bench ./cmd/ultra-bench

# Vision still requires the existing VLESS-only checkptr workaround on Go 1.27.
# Race instrumentation and all transport tests remain enabled.
.PHONY: test-race

.PHONY: test-ui
test-ui:
	python3 scripts/test-mobile-bootstrap.py
	python3 scripts/test-verify-miniapp.py
	python3 scripts/test-ingress-ssh.py
	python3 scripts/test-bridge-subscription.py
	node --test scripts/test-happ-import.cjs scripts/test-cabinet.cjs scripts/test-miniapp-preview.cjs scripts/test-diagnostic-delivery.cjs

test-race:
	go test -timeout 20m -race -gcflags='github.com/xtls/xray-core/proxy/vless/...=-d=checkptr=0' ./...

.PHONY: build-client-release
build-client-release:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o ultra-client-linux-amd64 ./cmd/ultra-client
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o ultra-client-linux-arm64 ./cmd/ultra-client

.PHONY: ansible-dist test-ansible test-ansible-exit test-replacement-ssh

ansible-dist:
	python3 scripts/build-release.py --ansible-only

test-ansible:
	python3 scripts/test-build-release-offline.py
	python3 scripts/test-clean-reinstall-ansible.py
	python3 scripts/test-clean-reinstall-stage.py
	python3 scripts/test-clean-reinstall-fail-closed.py
	python3 scripts/generate-ansible-ssh-policy.py --check
	python3 scripts/test-ansible-ssh-policy.py
	python3 scripts/test-bridge-cpu-weight.py
	python3 scripts/test-ansible-exit-driver.py
	python3 scripts/test-ansible-controller-process.py
	python3 scripts/test-ansible-controller-fence.py
	python3 scripts/test-ansible-execution-containment.py
	python3 scripts/test-ansible-db-tunnel-authorization.py
	python3 scripts/test-ansible-preserved-replica.py
	python3 scripts/test-db-tunnel-reuse.py
	python3 scripts/test-ansible-safe-diagnostic.py
	python3 scripts/test-release-ci.py
	python3 scripts/test-ansible-owned-file.py
	python3 scripts/test-ansible-input-types.py
	python3 scripts/test-relay-environment.py
	python3 scripts/test-ansible-operation-mapping.py
	python3 scripts/test-subscription-key-projection.py
	python3 scripts/test-ansible-runtime-effects.py
	python3 scripts/test-ansible-release-retention.py
	python3 scripts/test-ansible-retire-auto-upgrade.py
	python3 scripts/test-ansible-ingress.py
	python3 scripts/test-ingress-existing-lineages.py
	python3 scripts/test-ansible-retire-experiment.py
	python3 scripts/test-ansible-ingress-probe.py
	python3 scripts/test-ansible-adopt-baseline.py
	python3 scripts/test-ansible-adoption.py
	python3 scripts/test-ansible-adoption-tls.py
	python3 scripts/test-ansible-forward.py
	python3 scripts/test-ansible-exit-pin-rebind.py
	python3 scripts/test-ansible-age.py
	python3 scripts/test-ansible-nginx-capacity.py
	ANSIBLE_CONFIG="$(CURDIR)/deploy/ansible/ansible.cfg" ansible-lint --offline deploy/ansible/playbooks deploy/ansible/roles

# Disposable container: real SSH/Ansible with a simulated service manager.
test-ansible-exit: build-install
	python3 scripts/test-ansible-exit.py --installer "$(CURDIR)/ultra-install" --ansible-playbook "$$(command -v ansible-playbook)"

# Real SSHD and TCP-preserving proxy in a disposable loopback-only container.
test-replacement-ssh:
	python3 scripts/test-replacement-ssh-liveness.py

# Explicit operator action: builds committed HEAD in isolation, then replaces
# every configured non-DB host while preserving the PostgreSQL primary.
.PHONY: deploy deploy-build test-manual-deploy
deploy:
	$(if $(filter-out 0,$(strip $(RECOVER_VPN_WITHOUT_HAPP_PING))),$(error RECOVER_VPN_WITHOUT_HAPP_PING is no longer supported; Happ ping is mandatory),)
	python3 scripts/manual-deploy.py $(if $(INSTALL_CONFIG),--config "$(INSTALL_CONFIG)",)

deploy-build:
	python3 scripts/manual-deploy.py --build-only

test-manual-deploy:
	python3 scripts/test-manual-deploy.py
	python3 deploy/manual-update/test_activate.py
	python3 deploy/manual-update/test_stage.py

# Offline operator/recovery scripts are explicitly gated; Docker checks stay separate.
.PHONY: test-operator
test-operator: test-manual-deploy
	python3 scripts/test-benchmark-direct-ssh.py
	python3 scripts/test-operator-inputs.py
	python3 scripts/test-forward-broker-guard.py
	python3 scripts/test-operator-db-dump.py
	python3 scripts/test-recover-bootstrap-dns.py
