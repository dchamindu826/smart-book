#!/bin/sh
# daily database backup (keeps 14 days)
mkdir -p /opt/lumi/backups
sqlite3 /opt/lumi/data/lumi.db ".backup '/opt/lumi/backups/lumi-$(date +%F).db'"
find /opt/lumi/backups -name 'lumi-*.db' -mtime +14 -delete
