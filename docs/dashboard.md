# Web UI

Silver Scan has one web UI with three pages. Each page is a full 3D scene and lists the scans that belong to one verdict.

![The Clear page, a light 3D scene with the robot and the controls at the top right](images/page-clear.webp)

| Page | Scene | Shows | Rule |
| --- | --- | --- | --- |
| Suspicious | dark | medium risk scans, completed scans without a score, and failed scans in a Could not finish group | risk score 40 to 69 |
| Clear | light | completed scans with a low risk score | risk score below 40 |
| Threats | crimson | serious findings | risk score 70 or more |

| Suspicious | Threats | On a phone |
| --- | --- | --- |
| ![Suspicious page, a dark scene](images/page-suspicious.webp) | ![Threats page, a crimson scene](images/page-threats.webp) | ![Threats page on a phone, with the page picker at the bottom](images/phone-threats.webp) |

## Results

The Results button, left of Scan APK, opens every scan of the current page as a grid of square tiles in a plain black and white layout. Each group is one verdict, and its lead line is the rule that puts a scan there.

| Page | Groups | Rule |
| --- | --- | --- |
| Suspicious | Suspicious, Could not finish | risk 40 to 69 or no score, and scans that failed |
| Clear | All clear | risk under 40 |
| Threats | Deep threats | risk 70 or more |

Each tile draws a ring filled to the risk score, the score in the middle, and one dot per module. A dot is solid when that module raised a signal. Hover or focus shows the reasons, the age, and the start of the SHA 256 hash. Click a tile to open the full stored result. Select Show more to load the next 24.

The Suspicious page also has a Could not finish group for scans that stopped with an error. Their tile shows a cross and the word failed.

![Results for the Suspicious page, one tile with risk 47 and one failed scan below it](images/results-suspicious.webp)

On the Clear page the All clear group holds every scan under 40.

![Results for the Clear page, two clean tiles with low risk scores](images/results-clear.webp)

Hover over a tile, or move to it with the keyboard, to see the reasons.

![Results for the Threats page, the first tile turned into a card with the file name, two reasons, the risk, the age, and the hash](images/results-threats.webp)

Clicking a tile opens the scan detail. It lists the verdict, the risk score, the SHA 256, the size, the status, the job, the time, the reasons, and each module. Expand a module to read its raw output.

![Scan detail for a deep threat with risk 82, two reasons, and four modules](images/scan-detail.webp)

## Open it

1. Run `make up`.
2. Browse to `http://127.0.0.1:8000`.
3. Enter a key from `API_KEYS` in `.env` when the page asks for it.

![The Connect dialog that asks for an API key](images/connect.webp)

The browser keeps the key only in that tab. A key that is bound to one owner shows only that owner's scans.

## Move between pages

Use the three robot thumbnails (Suspicious, Clear, Threats) or the arrows at the top right, the arrow keys, a swipe on the selector, or the page chips in the menu. The 3D scene dips to black and swaps. The page data reloads for the new page.

When the page opens and you have not yet seen the deep threats in this tab, it moves to the crimson page by itself. After an upload finishes, it moves to the page that matches the verdict.

## Scan an APK

![The Scan an APK dialog with a drop area and the Start scan button](images/upload.webp)

Scan APK opens a dialog that accepts one `.apk` file by click or drop. A progress strip shows upload, queued, scanning, and verdict. The page checks the file before it uploads. The name must end in `.apk`, the file must not be empty, it must be at most 200 MB, and it must start with the zip signature. The server repeats these checks and decides, so a different `MAX_UPLOAD_MB` still applies. The page also checks that a job id has only letters, digits, underscores, and hyphens before it uses the id in an address.

## Errors and waiting

The page gives a clear message for each failure.

* `401` asks for a key again. `403` says you are not allowed to do that. `413` says the file is too large. `503` says the service is not ready.
* `429` shows how long to wait. The page reads the `Retry-After` header and sends no request of that kind before the time is up. After many wrong keys the API locks you out for `AUTH_LOCKOUT_SECONDS`. See [API health](troubleshooting/api-health.md).
* A request that takes longer than 20 seconds stops. An upload may take up to 30 minutes.
* When the browser is offline, the page says so and pauses its updates.

The page refreshes every 15 seconds. It pauses while the tab is hidden or the browser is offline, and after an error it waits 30 seconds, then 60 seconds, then 2 minutes. When a dialog closes, focus returns to the control that opened it.

## Menu

* **Services.** Health and latency for the API, Redis, MongoDB, MobSF, Living Intel, and MISP.
* **Threat intel.** Indicator totals, the top sources, and every feed with its state.
* **Privacy.** What stays local and which settings allow data to leave.
* **Access key.** Change or forget the key.

| Services | Threat intel |
| --- | --- |
| ![Menu with the Services sheet, every service up with its latency](images/menu-services.webp) | ![Menu with the Threat intel sheet, indicator totals, top sources, and feed states](images/menu-intel.webp) |

## Where the files live

The UI is in the `ui` folder at the repository root.

* **Served files.** The API serves `index.html`, `styles.css`, `main.js`, `app.js`, and the asset folders `js`, `scene`, `ghost`, `draco`, `fonts`, and `img`. Every other file in `ui`, such as `src`, `tools`, `poster`, and the package files, returns 404.
* **Scene code.** `main.js` runs the scene shell, the menu, and the dialogs. `app.js` holds all data and requests.
* **Building.** The 3D scene source is in `ui/src`. Run `npm run build` in the `ui` folder to rebuild `assets/js/scene.js`.

## Security

The page sends a strict content security policy. Scripts, styles, fonts, and media may come only from the same origin. Images and fetches may also use `data` and `blob` addresses. WebAssembly compilation and blob workers are allowed because the 3D ghost mesh is decoded that way. Framing the page, plugins, and a base tag are blocked. All scan text is written as plain text, never as markup. The page loads nothing from other sites and sets no cookies.

## Review without Docker

Run `python3 scripts/demo_dashboard.py` from the repository root and open port 8099 with the key `demo`. It serves the same UI with fake scans on all three pages. The script listens on `127.0.0.1` and port 8099 unless you set `DEMO_HOST` or `PORT`. Render sets `PORT` for the public demo. See [Deployment](deployment.md).

## Restyling

Panel colors for each page are variables in the Silver Scan layer at the end of `ui/styles.css`, one block per scene.

For the data behind the pages, see `GET /api/dashboard/scans` in [API service](services/api.md).
