# WOPI host — developer / deployment shortcuts (Debian 12/13)
PYTHON      ?= python3
VENV        ?= .venv
BIN         := $(VENV)/bin
PIP         := $(BIN)/pip
UVICORN     := $(BIN)/uvicorn
APP_MODULE  := app.main:create_app

SERVICE_NAME := wopi-host
INSTALL_DIR  := /opt/wopi-host
DATA_DIR     := /var/lib/wopi-host

.PHONY: help venv install install-dev run dev test lint check-config smoke \
        deploy service-enable service-restart service-status logs clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

$(VENV)/pyvenv.cfg:
	$(PYTHON) -m venv $(VENV)

venv: $(VENV)/pyvenv.cfg ## Create the virtual environment

install: venv ## Install runtime dependencies
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

install-dev: venv ## Install runtime + test dependencies
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements-dev.txt

run: install ## Run with production-ish settings (reads .env if exported)
	$(UVICORN) $(APP_MODULE) --factory --host 127.0.0.1 --port 8000 --proxy-headers

dev: install-dev ## Run locally over plain HTTP with proof keys relaxed for a stub OOS
	WOPI_HOST_BASE_URL=$${WOPI_HOST_BASE_URL:-http://localhost:8000} \
	WOPI_FILES_ROOT=./data/files WOPI_DB_PATH=./data/wopi.db \
	WOPI_TEMPLATES_DIR=./templates WOPI_STATIC_DIR=./static \
	WOPI_PROOF_KEYS_ENABLED=false WOPI_ALLOW_DISABLE_PROOF=true \
	$(UVICORN) $(APP_MODULE) --factory --reload --host 127.0.0.1 --port 8000

test: install-dev ## Run the pytest suite
	$(BIN)/pytest -q tests/

check-config: install ## Validate environment for production before deploying
	$(BIN)/python scripts/check_config.py

smoke: ## Quick REST smoke against a running instance (needs BASE + TOKEN)
	@: $${BASE:?set BASE=https://wopi.example.local}
	@: $${TOKEN:?set TOKEN=<valid access_token>}
	curl -sk "$$BASE/wopi/files/smoke?access_token=$$TOKEN" | $(PYTHON) -m json.tool

deploy: ## rsync code to $(INSTALL_DIR) (run as root or with sudo -E make deploy)
	rsync -a --delete \
	  --exclude .venv --exclude data --exclude .git --exclude .pytest_cache \
	  --exclude __pycache__ --exclude '*.pyc' --exclude '.env*' \
	  ./ $(INSTALL_DIR)/
	sudo cp deploy/wopi-host.service /etc/systemd/system/$(SERVICE_NAME).service
	sudo systemctl daemon-reload

service-enable: ## Enable + start the systemd service
	sudo systemctl enable --now $(SERVICE_NAME)

service-restart: ## Restart the service after config/code changes
	sudo systemctl restart $(SERVICE_NAME)

service-status:
	sudo systemctl status $(SERVICE_NAME) --no-pager -l

logs: ## Tail structured application logs from journald
	sudo journalctl -u $(SERVICE_NAME) -f

DEB_VERSION ?= 1.0.0

.PHONY: deb deb-clean

deb: ## Build the Debian package (.deb) with an interactive installer
	rm -rf dist
	bash packaging/build-deb.sh $(DEB_VERSION)
	@echo "Package built: $$(ls dist/*.deb)"

deb-install: deb ## Build and install the .deb locally (needs root/sudo)
	sudo dpkg -i dist/wopi-host-$(DEB_VERSION).deb || sudo apt-get -f install -y

deb-clean:
	rm -rf dist

clean:
	rm -rf .pytest_cache $(VENV)
	find . -name '__pycache__' -type d -prune -exec rm -rf {} +
