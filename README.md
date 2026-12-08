# WhatsApp Backup Google Drive Downloader Decryptor

Download your WhatsApp backups from Google Drive to your computer, and decrypt end-to-end encrypted ones.

> Based on [giacomoferretti/whatsapp-backup-downloader-decryptor](https://github.com/giacomoferretti/whatsapp-backup-downloader-decryptor)
> (Apache-2.0), with a web app, reliability and security fixes, and new commands. See [what's different](#whats-different-in-this-fork).

## What it can and can't do

- **Read-only.** It only downloads. It can't change or delete anything in your Google account, and the access
  token it requests only reaches WhatsApp's backup area (not your Drive files, Photos or Gmail).
- **Any WhatsApp backup can be downloaded.** Photos, voice notes and documents are ordinary files you can open.
- **Chats can be decrypted only for end-to-end encrypted backups that use the 64-digit key** (`.crypt15`).
  - Standard backups (`.crypt14`) are encrypted with a key WhatsApp keeps: restore them on a phone to read the chats.
  - Backups protected by a password instead of the 64-digit key aren't supported.

## Usage

Install (Python 3.9 or newer):

```shell
pip install git+https://github.com/naveenkarasu/whatsapp-backup-downloader-decryptor
```

Tip: `pipx install git+https://…` or `uv tool install git+https://…` (same URL) keeps wabdd in its own environment, so it
can't clash with your other Python packages. Remove it later with `pip uninstall wabdd` (or `pipx uninstall wabdd`,
`uv tool uninstall wabdd`).

### The easy way: the web app

```shell
wabdd ui
```

<img src=".github/assets/webui-choose.png" alt="Choose screen: two backups with their size and encryption type, what to include with sizes per category" width="850">

Your browser opens a step-by-step app: **Sign in → Choose → Download → Decrypt → Done**. It shows each backup's size and
encryption type, lets you skip media you don't need (videos, stickers…), checks your 64-digit key before decrypting,
resumes unfinished downloads, keeps the computer awake while it works, and opens Photos, Documents or Voice notes when
it's done. Choose **Download only** to skip decrypting.

It runs only on your computer: the server listens on `127.0.0.1`, opens with a private link printed when it starts, and refuses
requests from other sites. Nothing is sent anywhere except Google's backup service; there is no tracking.

<p>
  <img src=".github/assets/webui-signin.png" alt="Sign in: three numbered steps to get the oauth_token" width="32%">
  <img src=".github/assets/webui-download.png" alt="Download: progress, speed, time left and the queue of backups" width="32%">
  <img src=".github/assets/webui-done.png" alt="Done: where each backup was saved, file checks, and buttons to open Photos, Videos, Documents and Voice notes" width="32%">
</p>

<details>
<summary>See the whole flow (animated)</summary>

<img src=".github/assets/webui-flow.gif" alt="Animation: Sign in, Choose, key check, Download, Decrypt, Done" width="680">

</details>

#### Options

```shell
wabdd ui --port 8800      # use another port (the next free one is picked if 8765 is taken)
wabdd ui --no-browser     # don't open the browser; copy the printed link into it yourself
```

- The browser didn't open? Copy the `http://127.0.0.1:…` link printed in the terminal. The link only works on this computer.
- To quit, click **Quit wabdd** at the bottom of the page or press `Ctrl+C` in the terminal. Closing the tab doesn't
  stop a download in progress; open the link again to see it.

#### Where wabdd keeps things on your computer

- **Your sign-in**, if you tick "Remember me": in the system credential store (Windows Credential Manager, macOS
  Keychain, Linux Secret Service). Without one, in a user-only `tokens` folder inside the settings folder below.
- **Settings** (save folder, what to skip): `ui.json` in `%APPDATA%\wabdd` (Windows), `~/Library/Application Support/wabdd`
  (macOS) or `~/.config/wabdd` (Linux).
- **Your backups**: only in the folder you chose (by default `Documents/WhatsApp backups`).

To remove everything: click **Sign out** (Choose step), delete the settings folder, then sign out the "Android" device
at <https://myaccount.google.com/device-activity>.

### The command line

1. Sign in with the Google account your WhatsApp backs up to ([how to get the `oauth_token`](#getting-the-oauth_token))

    ```shell
    wabdd token YOUR_GOOGLE@EMAIL.ADDRESS
    ```

    The tokens are kept in your system's credential store (Windows Credential Manager, macOS Keychain, Linux Secret
    Service). Without one they go to `tokens/`; keep that folder private.

2. See the backups in your account

    ```shell
    wabdd list --account YOUR_GOOGLE@EMAIL.ADDRESS
    ```

3. Download

    ```shell
    wabdd download --account YOUR_GOOGLE@EMAIL.ADDRESS --backup PHONE_NUMBER   # one backup, e.g. 919876543210
    wabdd download --account YOUR_GOOGLE@EMAIL.ADDRESS --all                   # every backup
    ```

    - Interrupted? Run the same command again: finished files are checked and skipped.
    - Backups whose last upload never finished (common when Google storage is full) need `--include-uploading`.
    - Skip files with `--exclude "Media/WhatsApp Video/*"`.

4. Check the download (works offline, even after moving the folder)

    ```shell
    wabdd verify backups/PHONE_NUMBER_DATE
    ```

5. Decrypt (only end-to-end encrypted backups with the 64-digit key)

    ```shell
    wabdd decrypt --key-file keys/PHONE_NUMBER_decryption.key dump backups/PHONE_NUMBER_DATE
    ```

6. Sign out when you're done

    ```shell
    wabdd logout YOUR_GOOGLE@EMAIL.ADDRESS
    ```

    Then sign out the "Android" device it created at <https://myaccount.google.com/device-activity>.

Token files from older versions still work: `--master-token tokens/..._mastertoken.txt` or `--token-file ...`.

## What's different in this fork

- **A web app** (`wabdd ui`) for people who'd rather not use a terminal. It's part of the normal install and needs no
  extra packages: the server uses only Python's standard library.
- **New commands:** `list` (backups with size, message count, encryption type, upload state), `verify` (checks every
  file's MD5 checksum, offline thanks to the `manifest.json` written by `download`) and `logout`.
- **Choose backups without prompts:** `download --backup PHONE` (repeatable) or `--all`.
- **Downloads you can trust:** each file is checked against Google's MD5 checksum as it arrives, written to a `.part`
  file first, retried with backoff on network errors, and failures are listed with a non-zero exit code instead of
  being reported as success. Requests have timeouts, so a stalled connection can't hang forever.
- **Safer sign-in:** tokens are stored in the system credential store (or user-only files), the pasted cookie is
  hidden, and the sign-in is checked straight away with clear errors.
- **Path safety:** file names from the server or from decrypted metadata can't write outside the output folder.
- **Clear guidance for `.crypt14` and password-protected backups** instead of a wall of "not supported" warnings.
- **Fixes:** `wabdd` failed to start on Python 3.9 (upstream `main`), `--no-save-backup-metadata` now works, the reported version is
  correct, and Windows consoles no longer fail on non-ASCII output.

### Getting the 64-digit encryption key

#### Creating a new backup

1. Under `Settings > Chats > Chat backup > End-to-end encrypted backup`
2. Tap on `Turn on`
3. Choose `Use 64-digit encryption key instead`

    <img src=".github/assets/backup_key_step1.png" alt="64-Digit Key Step 1" width="300px">

4. Generate your 64-digit key
5. Copy the value into a text file (e.g. in this case `bf902e3b590af0ba781b75134c08026614ef6af12b754ee0139ebbd25f58481c`)

    <img src=".github/assets/backup_key_step2.png" alt="64-Digit Key Step 2" width="300px">

#### Using root access

1. Copy the `/data/data/com.whatsapp/encrypted_backup.key` to your pc
2. Run the following script

    ```python
    with open("encrypted_backup.key", "rb") as f:
        print(f.read()[-32:].hex())
    ```

3. Copy paste the output string into a new file

### Getting the `oauth_token`

1. Visit <https://accounts.google.com/EmbeddedSetup>
2. Login using the Google account associated in the WhatsApp backup settings.
3. You will get the following screen

    <img src=".github/assets/oauth_token_step1.png" alt="OAuth Step 1" width="600px">

4. Now click on "I agree", the form will load indefinitely.

    <img src=".github/assets/oauth_token_step2.png" alt="OAuth Step 2" width="600px">

5. Open the Developer Tools using `F12`, `CTRL+SHIFT+I` or by right-cliking the page > Inspect
6. Now go to the Application tab, under Cookies select `https://accounts.google.com`
7. Copy the value of the `oauth_token` cookie

    <img src=".github/assets/oauth_token_step3.png" alt="OAuth Step 3" width="600px">

## Frequently Asked Question

### Does this tool support normal backups (`.crypt14`)?

It downloads them, and their media is usable as is. The chat database can't be decrypted here, because its key is
held by WhatsApp. To read the chats, put the folder's `Databases`, `Backups` and `Media` into
`Android/media/com.whatsapp/WhatsApp/` on a phone and restore it with WhatsApp registered to the same number.

### I made the backup using a password instead of the 64-digit encryption key. Can I use this tool?

You can download it, but not decrypt it. Only the 64-digit key is supported.

### Can it see anything else in my Google account?

No. The access token is issued for WhatsApp's backup area only (`drive.appdata` as the WhatsApp app), and the tool only
sends read requests to `backup.googleapis.com`. The master token saved by `wabdd token` is more powerful, which is why
it is kept in the credential store and why you should run `wabdd logout` and sign out the device when finished.
