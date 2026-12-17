# ---------------------------------------------------------------------------
# Colmena v2.0 — V5 Resiliencia e Inmutabilidad (POL-COL-05)
#
# Regla 3-2-1-1-0:
#   * 3 copias      -> versión + réplica + retención WORM
#   * 2 medios      -> S3 estándar + S3 STANDARD_IA en otra región
#   * 1 fuera       -> réplica en región distinta (offsite)
#   * 1 inmutable   -> Object Lock en modo COMPLIANCE (ni root borra)
#   * 0 errores     -> verificación de hashes en la aplicación (V5)
#
# Ni las cuentas administrativas ni los agentes tienen permiso de borrar:
# el rol de backup solo puede escribir y leer. El borrado antes del plazo es
# imposible incluso para root mientras Object Lock esté en COMPLIANCE.
#
# Uso:
#   terraform init
#   terraform plan -var="bucket_name=colmena-respaldo-<sufijo>"
#   terraform apply
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }

    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5"
    }
  }
}

variable "region" {
  description = "Región primaria del almacén WORM."
  type        = string
  default     = "eu-west-1"
}

variable "replica_region" {
  description = "Región offsite para la réplica 3-2-1."
  type        = string
  default     = "eu-central-1"
}

variable "bucket_name" {
  description = "Nombre global único del bucket primario."
  type        = string
}

variable "replica_bucket_name" {
  description = "Nombre global único del bucket réplica (otra región)."
  type        = string
}

variable "retention_days" {
  description = "Días de retención inmutable (COMPLIANCE)."
  type        = number
  default     = 30

  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 3650
    error_message = "La retención debe estar entre 1 y 3650 días."
  }
}

variable "tags" {
  description = "Etiquetas comunes."
  type        = map(string)
  default = {
    Proyecto = "colmena"
    Vertice  = "V5"
    Entorno  = "produccion"
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = var.tags
  }
}

provider "aws" {
  alias  = "replica"
  region = var.replica_region

  default_tags {
    tags = var.tags
  }
}

# --- Claves KMS independientes por región ----------------------------------
resource "aws_kms_key" "backup" {
  description             = "Colmena V5: cifrado del almacén WORM primario"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "backup" {
  name          = "alias/${var.bucket_name}"
  target_key_id = aws_kms_key.backup.key_id
}

resource "aws_kms_key" "replica" {
  provider                = aws.replica
  description             = "Colmena V5: cifrado del almacén WORM réplica"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_kms_alias" "replica" {
  provider      = aws.replica
  name          = "alias/${var.replica_bucket_name}"
  target_key_id = aws_kms_key.replica.key_id
}

# --- Bucket primario con Object Lock ---------------------------------------
resource "aws_s3_bucket" "worm" {
  bucket              = var.bucket_name
  object_lock_enabled = true
  force_destroy       = false
}

resource "aws_s3_bucket_versioning" "worm" {
  bucket = aws_s3_bucket.worm.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id

  rule {
    default_retention {
      mode = "COMPLIANCE" # Ni siquiera root puede borrar antes del plazo.
      days = var.retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.worm]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.backup.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "worm" {
  bucket = aws_s3_bucket.worm.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- Bucket réplica offsite -------------------------------------------------
resource "aws_s3_bucket" "replica" {
  provider            = aws.replica
  bucket              = var.replica_bucket_name
  object_lock_enabled = true
  force_destroy       = false
}

resource "aws_s3_bucket_versioning" "replica" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "replica" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.replica]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "replica" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.replica.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "replica" {
  provider = aws.replica
  bucket   = aws_s3_bucket.replica.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# --- Rol de replicación -----------------------------------------------------
data "aws_iam_policy_document" "replication_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["s3.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "replication" {
  name               = "${var.bucket_name}-replication"
  assume_role_policy = data.aws_iam_policy_document.replication_assume.json
}

data "aws_iam_policy_document" "replication" {
  statement {
    effect = "Allow"
    actions = [
      "s3:GetReplicationConfiguration",
      "s3:ListBucket",
    ]
    resources = [aws_s3_bucket.worm.arn]
  }

  statement {
    effect = "Allow"
    actions = [
      "s3:GetObjectVersionForReplication",
      "s3:GetObjectVersionAcl",
      "s3:GetObjectVersionTagging",
    ]
    resources = ["${aws_s3_bucket.worm.arn}/*"]
  }

  statement {
    effect = "Allow"
    actions = [
      "s3:ReplicateObject",
      "s3:ReplicateDelete",
      "s3:ReplicateTags",
    ]
    resources = ["${aws_s3_bucket.replica.arn}/*"]
  }
}

resource "aws_iam_policy" "replication" {
  name   = "${var.bucket_name}-replication"
  policy = data.aws_iam_policy_document.replication.json
}

resource "aws_iam_role_policy_attachment" "replication" {
  role       = aws_iam_role.replication.name
  policy_arn = aws_iam_policy.replication.arn
}

resource "aws_s3_bucket_replication_configuration" "worm" {
  bucket = aws_s3_bucket.worm.id
  role   = aws_iam_role.replication.arn

  rule {
    id     = "colmena-offsite"
    status = "Enabled"

    filter {}

    delete_marker_replication {
      status = "Enabled"
    }

    destination {
      bucket        = aws_s3_bucket.replica.arn
      storage_class = "STANDARD_IA"
    }
  }

  depends_on = [
    aws_s3_bucket_versioning.worm,
    aws_s3_bucket_versioning.replica,
  ]
}

# --- Política: nadie borra, nadie cambia la retención ----------------------
data "aws_iam_policy_document" "worm_deny_destructive" {
  statement {
    sid    = "DenyDestructiveActions"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = [
      "s3:DeleteBucket",
      "s3:DeleteBucketPolicy",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutLifecycleConfiguration",
      "s3:PutBucketVersioning",
      "s3:PutBucketPolicy",
    ]

    resources = [
      aws_s3_bucket.worm.arn,
      "${aws_s3_bucket.worm.arn}/*",
    ]
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions = ["s3:*"]

    resources = [
      aws_s3_bucket.worm.arn,
      "${aws_s3_bucket.worm.arn}/*",
    ]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "worm" {
  bucket = aws_s3_bucket.worm.id
  policy = data.aws_iam_policy_document.worm_deny_destructive.json

  depends_on = [aws_s3_bucket_public_access_block.worm]
}

# El rol de escritura solo puede crear y leer objetos: no puede borrar,
# cambiar la retención ni desactivar el versionado. No existe ningún rol
# operativo con permiso de destrucción sobre este bucket.
data "aws_iam_policy_document" "backup_writer_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "backup_writer" {
  name               = "${var.bucket_name}-writer"
  assume_role_policy = data.aws_iam_policy_document.backup_writer_assume.json
}

data "aws_iam_policy_document" "backup_writer" {
  statement {
    effect    = "Allow"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.worm.arn]
  }

  statement {
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:GetObject",
      "s3:GetObjectVersion",
    ]
    resources = ["${aws_s3_bucket.worm.arn}/*"]
  }

  statement {
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey",
      "kms:Decrypt",
    ]
    resources = [aws_kms_key.backup.arn]
  }
}

resource "aws_iam_policy" "backup_writer" {
  name   = "${var.bucket_name}-writer"
  policy = data.aws_iam_policy_document.backup_writer.json
}

resource "aws_iam_role_policy_attachment" "backup_writer" {
  role       = aws_iam_role.backup_writer.name
  policy_arn = aws_iam_policy.backup_writer.arn
}

# --- Salidas ---------------------------------------------------------------
output "bucket_primario" {
  value       = aws_s3_bucket.worm.bucket
  description = "Bucket WORM primario."
}

output "bucket_replica" {
  value       = aws_s3_bucket.replica.bucket
  description = "Bucket réplica offsite."
}

output "rol_escritura_backups" {
  value       = aws_iam_role.backup_writer.arn
  description = "Rol sin permisos de borrado para el backup de Colmena."
}

output "retencion_dias" {
  value       = var.retention_days
  description = "Días de inmutabilidad COMPLIANCE."
}
