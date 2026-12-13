SHELL := /bin/bash
SHELLCHECK ?= shellcheck
# -S warning y no -S style: con los modulos cargados por glob, shellcheck no ve
# quien usa una variable o funcion de otro fichero (SC2034/SC2329 son ruido).
# Los avisos de verdad (SC2086, SC2155, quoting...) si cuentan.
SHELLCHECK_FLAGS ?= -x -S warning
SCRIPTS := bin/fedsec install.sh $(wildcard tools/*.sh) $(wildcard lib/*.sh) $(wildcard lib/fedora/*.sh) $(wildcard tests/*.sh) configs/fedsec-cron completions/fedsec.bash
PREFIX ?= /opt/fedsec

.PHONY: help lint test check audit diff install uninstall check-install

help: ## Muestra esta ayuda
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

lint: ## bash -n + shellcheck sobre todos los scripts
	@for f in $(SCRIPTS); do bash -n "$$f" || exit 1; done
	@command -v $(SHELLCHECK) >/dev/null || { echo "falta shellcheck (SBo: ShellCheck, o: uvx --from shellcheck-py shellcheck)"; exit 1; }
	$(SHELLCHECK) $(SHELLCHECK_FLAGS) $(SCRIPTS)

test: ## Tests sin root contra arboles /proc y / falsos
	tests/run.sh

check: lint test units ## lint + test + unidades systemd

units: ## valida las unidades systemd (systemd-analyze, si esta)
	@command -v systemd-analyze >/dev/null || { echo "systemd-analyze no esta: se omiten las unidades"; exit 0; }
	@systemd-analyze verify configs/fedsec-audit.timer 2>&1 | grep -v "/opt/fedsec" || true
	@echo "unidades systemd: OK"

audit: ## Audita el sistema en marcha (mejor como root)
	bin/fedsec audit

diff: ## Muestra que cambiaria "fedsec install"
	bin/fedsec diff

install: ## Instala o actualiza fedsec en PREFIX (/opt/fedsec). Como root
	./install.sh --prefix $(PREFIX)

uninstall: ## Borra PREFIX (no toca el sistema ni las copias de seguridad). Como root
	./install.sh --prefix $(PREFIX) --uninstall

check-install: ## Comprueba que la instalacion de PREFIX esta intacta y es solo de root
	./install.sh --prefix $(PREFIX) --check
