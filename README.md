# SA Navigator DE

An in-game collectible navigator for **Grand Theft Auto: San Andreas – The Definitive Edition** (Windows). Find the nearest remaining collectible and follow the game's native waypoint and vehicle GPS instead of checking an external map.

[Русская документация](README.ru.md) · [Download v0.39 (ZIP)](dist/SA_Navigator_DE_v0.39-beta.zip) · [Changelog](CHANGELOG.md)

## Gameplay preview

![Collectible categories: tags, horseshoes and snapshots](docs/screenshots/collectible-preview-v38.jpg)

*Actual gameplay frames from v0.38, cropped and combined to show category notifications, progress, distance, elevation and native radar markers.*

## Features

- Five categories: 100 graffiti tags, 50 snapshots, 50 horseshoes, 50 oysters and 70 unique stunt jumps.
- Reads live collectible progress; chooses the nearest remaining target and advances when it is collected.
- Native map waypoint and vehicle GPS, with automatic waypoint restoration when navigation is active and manual waypoint priority.
- Displays progress, distance, elevation for snapshots and horseshoes, approximate oyster depth and stunt jump start elevation, rounded to whole metres.
- 12 selectable interface languages; experimental automatic language detection.
- Automatic hidden monitor startup with the game; no Windows services, scheduled tasks or background processes intended to outlive the game.

## Requirements

- Windows x64 and Windows PowerShell 5.1.
- Steam version of SA Definitive Edition **1.0.113.21181** (`SanAndreas.exe`, 89,497,064 bytes).
- CLEO Redux 1.6.0 x64 and a working ASI loader installed separately.

Other game builds, storefront versions and compatibility with other radar mods have not been verified. This is an independently developed single-player mod.

## Installation

1. Close the game and back up your saves.
2. Download [SA_Navigator_DE_v0.39-beta.zip](dist/SA_Navigator_DE_v0.39-beta.zip) (open the file on GitHub and use Download raw file).
3. Extract the archive. Copy its `Win64` folder into the game's `Gameface/Binaries/` directory, merging the folders.
4. If upgrading an older SA Navigator build, remove its own old ASI and CLEO mod folder first. Do not remove unrelated files.
5. Start the game and load a save. Wait for the mod's loaded notification or for data to initialize. Navigation starts disabled; press F5 to enable it.

Expected layout beneath the game directory:

```text
Gameface/Binaries/Win64/
├── SA_Navigator.asi
└── cleo/
    └── SA_Navigator/
        ├── index.js
        ├── mod.json
        ├── PickupMonitor.ps1
        ├── JumpMonitor.ps1
        ├── settings.ini
        └── README.txt
```

## Controls

| Key | Action |
| --- | --- |
| F5 | Enable / disable navigation |
| F6 | Cycle to next category (while enabled) |
| F7 | Select nearest remaining target / reset skipped targets |
| F8 | Skip current target for this session/category |

The waypoint is shown on the map on foot as well as in a vehicle; the game's native GPS route is available when driving. Stunt jump detection may take longer to initialize.

## Languages

By default, `Win64/cleo/SA_Navigator/settings.ini` uses `Language=auto`. It reads the game settings from the Windows Documents folder (including OneDrive redirection). Only English and Russian automatic language codes are confirmed; unknown codes fall back to English.

To force a language, close the game and set `Language=en` (or one of the codes below), then restart.

`en`, `ru`, `de`, `fr`, `es`, `it`, `pt`, `pl`, `ja`, `ko`, `zh-cn`, `zh-tw`.

Changing the game's language during play is not guaranteed to update the mod immediately.

## Removal and limitations

Close the game. Delete only `Win64/SA_Navigator.asi` and `Win64/cleo/SA_Navigator/`. No original game assets are replaced. A normal removable player waypoint may remain in a saved game; remove it manually on the map if desired. Earlier experimental builds may have left different markers.

The mod reads game memory to identify collectibles and writes native radar waypoint data. It does not intentionally mark collectibles as completed or edit save files directly. The monitor scripts and ASI are specific to the supported game build, so back up saves and do not use on an unverified build.

## Development

**v0.39 is the current playable beta.** It has been manually exercised in-game by the project owner, but not exhaustively regression-tested. This repository preserves the tested package without changing the runtime files. The `source/` directory contains recovered launcher source; the shipped binary is the existing tested binary, not a fresh verified rebuild. See [source notes](source/README.md).

Custom map icons are not part of this version. Full v0.39 GPS and map screenshots are planned.

No game executable, game asset packages, save files or runtime logs are included. A distribution license has not yet been selected.
