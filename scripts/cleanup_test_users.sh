#!/bin/bash
# Delete the IAM test users created by scripts/seed_test_users.sh.
#
# Only users that are BOTH under the IAM path /access-review-test/ AND tagged
# purpose=access-review-test are deleted. Any other user is never touched.
#
# Usage: ./scripts/cleanup_test_users.sh [--profile NAME] [--yes]
#   Without --yes it lists what it would delete and asks first.
set -euo pipefail

AWS_PROFILE_ARG=()
SKIP_CONFIRM=false
while [[ $# -gt 0 ]]; do
  case $1 in
    --profile)
      AWS_PROFILE_ARG=(--profile "$2")
      shift 2
      ;;
    --yes|-y)
      SKIP_CONFIRM=true
      shift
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

aws_iam() { "$AWS_CMD" iam "$@" ${AWS_PROFILE_ARG[@]+"${AWS_PROFILE_ARG[@]}"}; }
# --output text separates values with tabs; turn them into lines and drop the
# \r that aws.exe adds on Windows.
lines() { tr '\t' '\n' | tr -d '\r' | grep -v -e '^$' -e '^None$' || true; }

TEST_PATH="/access-review-test/"
TAG_KEY="purpose"
TAG_VALUE="access-review-test"

TARGETS=()
for name in $(aws_iam list-users --path-prefix "$TEST_PATH" \
    --query 'Users[].UserName' --output text | lines); do
  value=$(aws_iam list-user-tags --user-name "$name" \
    --query "Tags[?Key=='$TAG_KEY'].Value | [0]" --output text | tr -d '\r')
  if [ "$value" = "$TAG_VALUE" ]; then
    TARGETS+=("$name")
  else
    echo "Skipping $name: under $TEST_PATH but not tagged $TAG_KEY=$TAG_VALUE"
  fi
done

if [ ${#TARGETS[@]} -eq 0 ]; then
  echo "No tagged test users found. Nothing to delete."
  exit 0
fi

echo "Test users to delete: ${TARGETS[*]}"
if [ "$SKIP_CONFIRM" != true ]; then
  read -p "Delete these ${#TARGETS[@]} users? (y/n) " -n 1 -r
  echo
  if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Cancelled."
    exit 0
  fi
fi

for name in "${TARGETS[@]}"; do
  echo "- $name"
  # A user can't be deleted while anything is attached to it, so remove
  # credentials, policies and group memberships first. The seed script
  # creates no credentials, but someone may have added them since.
  aws_iam delete-login-profile --user-name "$name" 2> /dev/null && echo "  removed console password" || true
  for key in $(aws_iam list-access-keys --user-name "$name" \
      --query 'AccessKeyMetadata[].AccessKeyId' --output text | lines); do
    aws_iam delete-access-key --user-name "$name" --access-key-id "$key"
    echo "  deleted an access key"
  done
  for serial in $(aws_iam list-mfa-devices --user-name "$name" \
      --query 'MFADevices[].SerialNumber' --output text | lines); do
    aws_iam deactivate-mfa-device --user-name "$name" --serial-number "$serial"
    aws_iam delete-virtual-mfa-device --serial-number "$serial" 2> /dev/null || true
    echo "  removed an MFA device"
  done
  for arn in $(aws_iam list-attached-user-policies --user-name "$name" \
      --query 'AttachedPolicies[].PolicyArn' --output text | lines); do
    aws_iam detach-user-policy --user-name "$name" --policy-arn "$arn"
    echo "  detached ${arn##*/}"
  done
  for policy in $(aws_iam list-user-policies --user-name "$name" \
      --query 'PolicyNames' --output text | lines); do
    aws_iam delete-user-policy --user-name "$name" --policy-name "$policy"
    echo "  deleted inline policy $policy"
  done
  for group in $(aws_iam list-groups-for-user --user-name "$name" \
      --query 'Groups[].GroupName' --output text | lines); do
    aws_iam remove-user-from-group --user-name "$name" --group-name "$group"
    echo "  removed from group $group"
  done
  aws_iam delete-user --user-name "$name"
  echo "  deleted"
done
echo "Done."
