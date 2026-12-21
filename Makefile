.PHONY: up down demo demo-traffic test test-collector test-engine console identity-e2e operator-e2e test-deploy

up:
	docker compose -f sandbox/docker-compose.yml up -d --build --wait

down:
	docker compose -f sandbox/docker-compose.yml down

demo:
	docker compose -f sandbox/docker-compose.yml exec -T oddleaf-engine /app/.venv/bin/python /demo/mira.py

# Exercise anonymous traffic via Envoy without the synthetic identity source.
demo-traffic:
	@for id in 101 102 103 104 105 106 107 108; do \
		curl -fsS http://127.0.0.1:8080/invoices/$$id >/dev/null || exit 1; \
	done
	@echo "Sent eight requests. Open http://127.0.0.1:8000/ to inspect traffic."

test: test-collector test-engine console

test-collector:
	cd collector && go test -race ./...

test-engine:
	cd engine && uv run --frozen pytest -q

console:
	cd console && npm ci && npm run build

identity-e2e:
	cd engine && uv sync --frozen
	PYTHONPATH=engine/src:. engine/.venv/bin/python tests/identity_e2e/run_e2e.py
	PYTHONPATH=engine/src:. engine/.venv/bin/python tests/identity_e2e/test_authority_regression.py

operator-e2e:
	cd engine && uv sync --frozen
	PYTHONPATH=engine/src:. engine/.venv/bin/python tests/identity_e2e/operator_login.py

test-deploy:
	helm lint deploy/helm/oddleaf
	helm template oddleaf deploy/helm/oddleaf | diff -u deploy/kubernetes/oddleaf.yaml -
	helm template oddleaf deploy/helm/oddleaf --set als.enabled=true --set als.tlsSecret=oddleaf-als >/dev/null
	docker compose -f deploy/compose.yaml config --no-env-resolution --quiet
