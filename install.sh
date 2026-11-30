#!/bin/bash
# Stop at the first failing step: "Installation complete!" used to follow a failed pip.
set -e

echo "Installing Kosty - AWS Cost Optimization Tool..."

# Install dependencies
pip install -r requirements.txt

# Install the package in development mode
pip install -e .

echo "Installation complete!"
echo ""
echo "Usage examples:"
echo "  kosty ebs check-detached"
echo "  kosty --organization lb check-no-targets"
echo "  kosty --region us-west-2 ec2 check-idle-instances --days 14"
echo ""
echo "For help: kosty --help"