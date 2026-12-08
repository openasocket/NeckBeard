#!/usr/bin/env bash
# DEPRECATED / MIGRATED TO CREWFLASHMOB:
# NeckBeard's standalone Claude Code terminal statusline widget has been handed off
# to CrewFlashMob (`crew-flashmob dashboard`), which works 100% standalone without
# requiring NeckBeard or Crew Desktop.
# Kept as a non-crashing shim so legacy ~/.claude/settings.json statusLine entries
# exit cleanly with a concise migration hint instead of failing.

lvl="${NECKBEARD_LEVEL:-full}"
if [ "$lvl" = "off" ]; then
  exit 0
fi

if command -v crew-flashmob >/dev/null 2>&1; then
  printf '\033[38;5;42m● NECKBEARD -> CrewFlashMob (crew-flashmob dashboard)\033[0m'
else
  printf '\033[38;5;214m● NECKBEARD [status bar moved to CrewFlashMob]\033[0m'
fi
