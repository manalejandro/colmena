# Infraestructura Colmena v2.0

Artefactos declarativos que aterrizan los seis vértices en infraestructura real.
La aplicación Node de `src/` implementa el mismo contrato en proceso; estos
ficheros son la capa de plataforma para producción.

| Fichero | Vértice | Qué garantiza |
| --- | --- | --- |
| `k8s/networkpolicy.yaml` | V1 | Deny-by-default, núcleo solo accesible por proxy de inspección, sandboxes sin egreso. |
| `opa/colmena.rego` | V2 | mTLS, tokens ≤ 900 s, MFA, scopes y profundidad de delegación ≤ 3. |
| `nginx/colmena.conf` | V4 + V6 | Rate limiting multinivel, fricción 429, mTLS de núcleo y fallback estático L2. |
| `terraform/worm.tf` | V5 | Object Lock COMPLIANCE, réplica offsite, KMS y rol de backup sin borrado. |

## Validación local

```bash
# Kubernetes (sin aplicar)
kubectl apply --dry-run=client -f infra/k8s/networkpolicy.yaml

# OPA
opa eval -d infra/opa/colmena.rego -i infra/opa/ejemplo-entrada.json \
  'data.colmena.zerotrust'

# NGINX
sudo nginx -t -c /etc/nginx/nginx.conf

# Terraform
terraform -chdir=infra/terraform init -backend=false
terraform -chdir=infra/terraform validate
```

## Notas de seguridad

- `__COLMENA_GATEWAY_SECRET__` debe sustituirse desde un Secret de Kubernetes o
  un gestor de secretos. Nunca se versiona en claro.
- El listener `9443` es el único que expone `/admin/`; el listener público
  devuelve 404 para esa ruta.
- El bucket WORM no lo puede borrar ni root mientras la retención COMPLIANCE
  esté vigente. `terraform destroy` fallará por diseño.
- Las NetworkPolicy de Cilium son opcionales; se incluyen para bloquear el
  endpoint de metadata cloud desde los sandboxes.
