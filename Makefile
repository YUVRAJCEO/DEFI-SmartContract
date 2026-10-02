up:        ; docker compose up --build
test:      ; cd backend && pip install -e ".[dev]" && pytest -q
lint:      ; cd backend && ruff check .
migrate:   ; cd backend && alembic revision --autogenerate -m "$(m)" && alembic upgrade head
image:
	@test -n "$(ENGINE)" && test -n "$(VERSION)" || (echo "usage: make image ENGINE=semgrep VERSION=x.y.z" && exit 1)
	@case "$(ENGINE)" in \
	  gitleaks) f=Dockerfile.gitleaks ;; trivy) f=Dockerfile.trivy ;; foundry) f=Dockerfile.foundry ;; slither) f=Dockerfile.slither ;; *) f=Dockerfile.pip ;; esac; \
	docker build -f sandbox-images/$$f --build-arg ENGINE=$(ENGINE) --build-arg VERSION=$(VERSION) \
	  -t defisentinel/$(ENGINE):dev sandbox-images
