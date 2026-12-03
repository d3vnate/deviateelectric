#!/usr/bin/env bash
# =============================================================================
# Deviate Electric — contact-form infrastructure bootstrap
#
# Automates, in order:
#   1. GCP Secret Manager population (PrivateEmail SMTP password)
#   2. Optional reCAPTCHA v3 secret population
#   3. app.yaml project-ID substitution
#
# Prerequisites:
#   - gcloud CLI authenticated with a project selected:
#       gcloud auth login && gcloud config set project <your-project-id>
#
# Usage:
#   ./infra/setup.sh
#
# Safety:
#   - Idempotent: adds a new secret version when the secret already exists.
#   - Never prints secrets or writes them to disk.
# =============================================================================
set -euo pipefail

readonly MAILBOX="donny@deviateelectric.com"
readonly PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly APP_YAML="$PROJECT_ROOT/app.yaml"

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

# --------------------------- 0. Preflight checks ----------------------------
step "Preflight: verifying gcloud"
command -v gcloud >/dev/null || { echo "ERROR: gcloud CLI not found"; exit 1; }

GCLOUD_PROJECT="${GCLOUD_PROJECT:-$(gcloud config list --format='value(core.project)' 2>/dev/null || true)}"
if [[ -z "$GCLOUD_PROJECT" ]]; then
  echo "ERROR: no gcloud project selected (gcloud config set project <id>)"
  echo "       Alternatively: GCLOUD_PROJECT=<project-id> ./infra/setup.sh"
  exit 1
fi
echo "GCP project: $GCLOUD_PROJECT"

store_secret() { # store_secret <name> <file>
  local name="$1" src="$2"
  if gcloud secrets describe "$name" >/dev/null 2>&1; then
    gcloud secrets versions add "$name" --data-file="$src"
    echo "Added new version to existing secret: $name"
  else
    gcloud secrets create "$name" --data-file="$src"
    echo "Created secret: $name"
  fi
}

# ------------------------ 1. Secret Manager: SMTP ---------------------------
step "Storing PrivateEmail SMTP password for $MAILBOX"
read -rsp "Enter the PrivateEmail password for $MAILBOX (Enter to skip): " SMTP_PASSWORD
echo
if [[ -n "$SMTP_PASSWORD" ]]; then
  SMTP_TMP=$(mktemp)
  printf '%s' "$SMTP_PASSWORD" > "$SMTP_TMP"
  store_secret "privateemail-smtp-password" "$SMTP_TMP"
  shred -u "$SMTP_TMP" 2>/dev/null || rm -f "$SMTP_TMP"
else
  echo "Skipped — sends will return 502 until the secret exists."
fi

# ------------------------ 2. Secret Manager: reCAPTCHA ----------------------
step "reCAPTCHA secret"
if gcloud secrets describe "recaptcha-secret-key" >/dev/null 2>&1; then
  echo "Secret 'recaptcha-secret-key' already exists — leaving untouched."
else
  read -rsp "Enter reCAPTCHA v3 SECRET key (Enter to skip): " RECAPTCHA_INPUT
  echo
  if [[ -n "$RECAPTCHA_INPUT" ]]; then
    RC_TMP=$(mktemp)
    printf '%s' "$RECAPTCHA_INPUT" > "$RC_TMP"
    store_secret "recaptcha-secret-key" "$RC_TMP"
    shred -u "$RC_TMP" 2>/dev/null || rm -f "$RC_TMP"
  else
    echo "Skipped — captcha verification stays disabled."
  fi
fi

# -------------------- 3. app.yaml project substitution -----------------------
step "Substituting project ID in app.yaml"
if grep -q "YOUR_PROJECT_ID" "$APP_YAML"; then
  sed -i.bak "s/YOUR_PROJECT_ID/$GCLOUD_PROJECT/g" "$APP_YAML"
  rm -f "$APP_YAML.bak"
  echo "Replaced YOUR_PROJECT_ID with $GCLOUD_PROJECT in app.yaml."
else
  echo "app.yaml already has a concrete project ID — skipping."
fi

# ------------------------------- Summary -------------------------------------
step "Done!"
cat <<SUMMARY
Remaining steps:

  1. DNS (Google Cloud DNS) — required for deliverability:
       - Fix SPF at the apex so it is ONE string:
           "v=spf1 include:spf.privateemail.com ~all"
       - Add the PrivateEmail DKIM TXT records from the Private Email
         dashboard (selectors privateemail and privateemail2)
       - Add _dmarc: "v=DMARC1; p=none; rua=mailto:dmarc@deviateelectric.com"
  2. Deploy:
       ./infra/deploy.sh
  3. Submit the form on the live site and watch:
       gcloud app logs tail -s default
SUMMARY
