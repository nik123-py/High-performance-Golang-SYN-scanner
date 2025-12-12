#!/bin/bash
# Example usage script for the SYN scanner

# Find network interface (Linux)
INTERFACE=$(ip route | grep default | awk '{print $5}' | head -n1)

# Get local IP
LOCAL_IP=$(ip addr show $INTERFACE | grep "inet " | awk '{print $2}' | cut -d/ -f1)

# Example target (change this)
TARGET_IP="192.168.1.1"

echo "Interface: $INTERFACE"
echo "Local IP: $LOCAL_IP"
echo "Target IP: $TARGET_IP"
echo ""
echo "Running scanner..."
echo ""

sudo ./scanner -i "$INTERFACE" -t "$TARGET_IP" -l "$LOCAL_IP" -p 1 -P 1024 -w 100

