#!/bin/bash
# Create three IAM test users that the access review should flag.
#
#   test-terminated-user  HR roster says terminated        -> TERMINATED_ACCESS
#   test-overprivileged   admin, but HR title is Marketing -> UNJUSTIFIED_ADMIN
#   test-orphan           not in HR roster, no owner tag   -> NO_OWNER
#
# Safety:
# - No console password and no access keys are created, so nobody can sign in
#   or make API calls as these users. Their policies can never be used.
# - Every user is created under the IAM path /access-review-test/ and tagged
#   purpose=access-review-test. scripts/cleanup_test_users.sh deletes only
#   users that have both.
# - If a user with one of these names already exists without the tag, the
#   script stops instead of changing it.
#
# Usage: ./scripts/seed_test_users.sh [--profile NAME]
set -euo pipefail

AWS_PROFILE_ARG=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --profile)
      AWS_PROFILE_ARG=(--profile "$2")
      shift 2
      ;;
    *)
      echo "Unknown option: $1"
      exit 1
      ;;
  esac
done

if command -v aws &> /dev/null; then
  AWS_CMD="aws"
elif command -v aws.exe &> /dev/null; then
  AWS_CMD="aws.exe"
else
  echo "Error: AWS CLI is not installed."
  exit 1
fi

# IAM is a global service; the region only matters for the API endpoint.
aws_iam() { "$AWS_CMD" iam "$@" ${AWS_PROFILE_ARG[@]+"${AWS_PROFILE_ARG[@]}"}; }

TEST_PATH="/access-review-test/"
TAG_KEY="purpose"
TAG_VALUE="access-review-test"
POLICY_PREFIX="arn:aws:iam::aws:policy"

has_test_tag() {
  local value
  value=$(aws_iam list-user-tags --user-name "$1" \
    --query "Tags[?Key=='$TAG_KEY'].Value | [0]" --output text | tr -d '\r')
  [ "$value" = "$TAG_VALUE" ]
}

seed_user() {
  local name="$1" policy="$2"
  if aws_iam get-user --user-name "$name" > /dev/null 2>&1; then
    if ! has_test_tag "$name"; then
      echo "Error: user $name already exists and is not a test user. Not touching it."
      exit 1
    fi
    echo "= $name already exists (tagged test user)"
  else
    aws_iam create-user --user-name "$name" --path "$TEST_PATH" \
      --tags "Key=$TAG_KEY,Value=$TAG_VALUE" > /dev/null
    echo "+ created $name"
  fi
  aws_iam attach-user-policy --user-name "$name" --policy-arn "$POLICY_PREFIX/$policy"
  echo "  attached ${policy##*/}"
}

seed_user test-terminated-user job-function/ViewOnlyAccess
seed_user test-overprivileged AdministratorAccess
seed_user test-orphan job-function/ViewOnlyAccess

echo
echo "Done. None of these users has a password or access key."
echo "Remove them with: ./scripts/cleanup_test_users.sh"
