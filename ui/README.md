# Silver Scan web UI

This folder holds the web UI of Silver Scan. The API serves it on port `8000`. You use it to upload an APK, watch the scan, and read the verdict.

## What the UI does

The UI has three pages. Each page is a full screen 3D scene and lists the scans that belong to one verdict. The API assigns the verdict from the risk score in `app/dashboard.py`.

* Suspicious uses the dark scene and the dark robot thumbnail. It lists scans with a risk score from 40 to 69, completed scans with no score, and scans that failed. Failed scans appear in a group named Could not finish.
* Clear uses the light scene. Its list group is titled All clear. It lists scans with a risk score under 40.
* Threats uses the crimson scene. Its list group is titled Deep threats. It lists scans with a risk score of 70 or more.

Use the robot thumbnails or arrows under the top buttons (at the bottom on narrow screens), the left and right arrow keys, or the page chips in the menu to move between pages. When you open the UI and it holds deep threats you have not seen in the current tab, it moves to the crimson page.

Other controls

* `Scan APK` opens a dialog that accepts one `.apk` file by click or drop. A progress strip shows upload, queued, scanning, and verdict. After the scan finishes, the UI moves to the page that matches the verdict.
* `Results` sits between the menu button and `Scan APK`. It opens every scan of the current page as a full screen grid of tiles. The groups and their rules come from `GROUPS` and `PAGE_GROUPS` in `app.js`. Each tile shows a ring filled to the risk score and one dot for each scan module. A solid dot means that module raised a signal. Select a tile to open the full stored result. Select `Show more` to load the next 24 tiles.
* The menu has the panels Services, Threat intel, Privacy, and Access key. Services shows health and latency of the API, Redis, MongoDB, MobSF, Living Intel, and MISP. Access key lets you change or forget the key.

The UI asks for an API key from `API_KEYS` in `.env`. It keeps the key in `sessionStorage` for the current browser tab only and sends it in the `X-API-Key` header. A key bound to one owner (`key=owner`) shows only that owner's scans. For more detail, see [Dashboard](../docs/dashboard.md).

## How the UI talks to the API

`app.js` sends every request through one function. It adds the key header, sets a timeout, and turns an error status into a clear message.

* A normal request times out after 20 seconds. An upload times out after 30 minutes. The UI polls a queued scan every 3 seconds, then every 10 seconds after two minutes, and gives up after 20 minutes. The scan keeps running and appears on its page later.
* `401` asks you for a key again. `403` says you are not allowed to do that. `413` says the file is larger than the server accepts. `503` says the service is not ready.
* `429` shows how long to wait. The UI reads the `Retry-After` header, and it makes no request of that kind until the time is up.
* When the browser is offline, the UI says so and pauses its updates. It resumes when the browser is back online.
* The page refreshes the scan list every 15 seconds. It pauses while the tab is hidden or the browser is offline. After an error it waits 30 seconds, then 60 seconds, then 2 minutes before it tries again.

## Upload checks in the browser

Before the upload starts, the UI applies the same rules as the server in `app/main.py`.

* The file name ends in `.apk`.
* The file is not empty.
* The file is at most 200 MB, the default of `MAX_UPLOAD_MB`. If you change `MAX_UPLOAD_MB`, the server still decides and answers `413` for a file that is too large.
* The first four bytes are the zip signature `PK\x03\x04`.

The UI also accepts a job id only when it has 1 to 128 letters, digits, underscores, or hyphens, so an id from the server can never act as a path segment. When a dialog closes, focus returns to the button that opened it.

## Open the UI

1. Start the stack with `make up`.
2. Open `http://127.0.0.1:8000`.
3. Enter an API key when the page asks for it.

To try the UI without Docker, run this command from the repository root. It serves the same UI with fake scans.

```bash
python3 scripts/demo_dashboard.py
```

Open `http://127.0.0.1:8099` and use the key `demo`.

A plain static file server does not work, because the pages need the API.

## Files the API serves

The API serves only these files from this folder.

* `index.html`, `styles.css`, `main.js`, and `app.js`.
* Files in `assets/js`, `assets/scene`, `assets/ghost`, `assets/draco`, `assets/fonts`, and `assets/img`.

Every other path, such as `src`, `tools`, `poster`, and the `package.json` files, returns 404.

## File layout

* `main.js` runs the scene shell, the page switching, the menu, and the dialogs.
* `app.js` holds the scanner data and the API requests.
* `src/` holds the source of the 3D scene.
* `assets/js/scene.js` is the built bundle that the page loads.
* `assets/scene/scene.json` holds the meshes, materials, lights, camera, and animation curves of the scene.
* `tools/` holds Python and Node scripts that build `scene.json` and check the crimson scene against the poster.
* `poster/` holds the poster measurements. See [Poster map](poster/POSTER-MAP.md).

## Build the 3D scene

You need Node.js. Run these commands in this folder.

1. Install the dependencies.

   ```bash
   npm install
   ```

2. Build the minified bundle into `assets/js/scene.js`.

   ```bash
   npm run build
   ```

To rebuild on every save while you edit, run `npm run dev` instead.

The scene code is in `src/scene.js`, which renders the dark and light scenes and the droid. `src/crimson.js` draws the crimson scene, which has the stone lettering, the ghost, the rocks, and the platform. Look settings are in the `TUNE` constant at the top of `src/scene.js`. Add `?debug` to the page address to expose `window.__neat` in the browser console. Add `?still` to freeze the idle motion and hold the poster pose.

In the crimson scene, the ghost follows the pointer, and a click on the ghost or the `S` key shatters or restores the lettering. A click on the droid makes it hop and spin. Dragging spins it. The scene falls back to `assets/img/crimson-poster.webp` when WebGL is not available.

## Rebuild scene.json

`tools/export_scene.py` reads a Blender file and writes `assets/scene/scene.json`. The Blender source file is not in this repository. Set `NEATBOX_BLEND` to the path of your copy.

```bash
pip install numpy zstandard
NEATBOX_BLEND=/path/to/file.blend python3 tools/export_scene.py
```

## Check the crimson scene against the poster

The script `verify:poster` in `package.json` takes a screenshot of the crimson scene and scores it against `poster/crimson-circuit-veil.fingerprint.json`. It needs a page served at `http://127.0.0.1:5173/`, plus the Python packages `numpy`, `Pillow`, and `scipy`. See [Poster map](poster/POSTER-MAP.md) for the method and the last results.
