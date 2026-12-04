# Crimson Circuit Veil digital map and footprint

A map from every element in the poster to the code that draws it, plus the measured footprint the build is checked against.

## Identity of the poster

| | |
|---|---|
| File | `Crimson Circuit Veil_ Halloween Droid Poster.png` |
| Title | Crimson Circuit Veil, Halloween Droid Poster |
| SHA 256 | `959dac5033bbe47c2ed75525fc99d3495d549b86286477b99bc1cd7bb18d5f31` |
| Size | 1672 x 941 px, 1842754 bytes |
| Perceptual hashes | aHash `001818183f7efc08`, dHash `e8f0f0e8ebb89012`, pHash `9926799227d89cad` |
| Mean color | RGB [68.4, 16.9, 9.1], mean luma 0.107, red share 0.725, black pixels 49.7% |
| Palette | rgb(3,0,0) 25%, rgb(47,3,1) 16%, rgb(78,7,2) 16%, rgb(23,0,0) 14%, rgb(117,13,5) 13%, rgb(147,46,22) 9% |

The full fingerprint (hashes, 32 by 18 brightness grid, 16 by 9 color grid, statistics for each element, thresholds) is in `poster/crimson-circuit-veil.fingerprint.json`. `poster/poster-annotated.png` shows the element boxes drawn on the poster.

## Element map

Boxes are in poster pixels (1672 by 941). Brightness and hot glow numbers are measured on the poster. The last column is what the page does with the element.

| Element | Box (x0,y0,x1,y1) | Poster luma / red share / hot | Drawn by | Interaction |
|---|---|---|---|---|
| Stone lettering, row 1 | 305,50,1385,215 | 0.060 / 0.935 / 0.000 | `src/crimson.js` ROWS[0], Anton glyphs in 3D, procedural cracked stone texture | Click a letter to burst it and its neighbors into rubble. They gather back after about 10 seconds. Click the ghost to shatter or return all letters. The `S` key does the same. |
| Stone lettering, row 2 | 285,235,1405,385 | 0.141 / 0.772 / 0.032 | `ROWS[1]`; letters inside the ghost's break zone are shattered | Letters near the ghost break and heal as it moves. |
| Stone lettering, row 3 | 275,405,1420,560 | 0.091 / 0.858 / 0.005 | `ROWS[2]` | Same as row 2. |
| Ghost (dome, eyes, rim light) | 755,225,935,360 | 0.464 / 0.536 / 0.223 | `src/crimson.js` lathe mesh + `GHOST_VS/FS` shaders, eye sprites, orange point light | Follows the pointer at a capped speed of about 3 units per second and idles in a slow figure of eight. Click it to shatter or recall the lettering. |
| Droid | 745,350,965,755 | 0.260 / 0.548 / 0.137 | `scene.json` robot (unchanged geometry), scaled by 1.45 and lowered into the pit (`CRIMSON_ROBOT`), with the black metal material `dark metal@crimson`, warm rim lights | Head follows the cursor at a capped speed. Click the left half or the right half to spin it opposite ways. Drag to spin it. A click also makes it hop and sends an ember burst. |
| Pit glow column | 770,650,940,785 | 0.645 / 0.453 / 0.309 | `in@crimson` pit material (glow shader), fill light in the pit, additive sprite behind the legs | Brightens on every click. |
| Glowing wires, left | 0,560,600,850 | 0.154 / 0.696 / 0.028 | `scene.json` `lines` object, stretched by 1.9, lifted and tilted (`_cs`, `_co`, `_cr` in `scene.js`), material `linesMats.crimson` | One continuous flow in a single direction. A click speeds it up for a moment. |
| Glowing wires, right | 1000,445,1672,745 | 0.152 / 0.695 / 0.038 | same object as left | same |
| Stepped platform and glow ring | 420,775,1210,865 | 0.157 / 0.712 / 0.030 | `src/crimson.js` three annuli + torus + floor glow | Ring flares on click. |
| Rocks, bottom left | 0,835,700,941 | 0.052 / 0.841 / 0.001 | `src/crimson.js` displaced icosahedra and slabs | Static. |
| Rocks, bottom right | 1240,750,1672,941 | 0.066 / 0.879 / 0.000 | same | Static. |
| Black sky, left | 0,0,280,400 | 0.002 / 0.872 / 0.000 | Black background, a vignette in CSS, and haze masks | None. |
| Black sky, right | 1430,0,1672,400 | 0.003 / 0.889 / 0.000 | same | None. |

Layer order, from back to front, is black sky, red glow, stone lettering (layer depth 6 behind the frame), red haze, ghost (3.6 behind), droid, wires and pit, platform, floor fog, rocks, embers. The lettering, ghost and haze are camera facing layers placed by poster pixel; a real vertical wall would sink below the floor at the poster's camera angle (14 degrees down, 133 px per world unit).

## How the build is verified

`tools/fingerprint.py verify` measures the same things on a screenshot of the page in the `?still` pose. In that pose there is no idle sway and no parallax, the letters are settled, and the wire glow phase is fixed. The script compares the measurements with the poster. The tolerances are choices made for this project.

| Check | Tolerance |
|---|---|
| Brightness layout (Pearson r of 32 by 18 luma grids) | r of at least 0.80 |
| Color layout (RMSE of 16 by 9 color grids) | at most 0.10 |
| Brightness distribution (earth mover's distance) | at most 0.045 |
| Palette distance (share weighted RGB) | at most 38 |
| Mean luma | within 0.035 |
| Red share of the mean color | within 0.035 |
| Pure black pixel share | within 0.12 |
| Hot ember pixel share (render divided by poster) | 0.35 to 3.0 |
| Brightness centroid | within 0.07 of the frame |
| Each element box, luma | within 0.10 |
| Each element box, red share | within 0.10, only where the poster box has a luma of at least 0.06 |
| Element boxes passing | at least 75% |

Perceptual hash distances are reported but do not decide pass or fail.

### Last result

| Check | 836 by 470 render | 1672 by 941 render |
|---|---|---|
| structure, luma grid correlation | pass 0.827 | pass 0.813 |
| color grid RMSE | pass 0.075 | pass 0.08 |
| luma histogram EMD | pass 0.0268 | pass 0.0256 |
| palette distance (share weighted) | pass 10.1 | pass 12.2 |
| mean luma | pass 0.107 / 0.0888 | pass 0.107 / 0.095 |
| red share | pass 0.7246 / 0.7499 | pass 0.7246 / 0.7359 |
| black fraction | pass 0.4968 / 0.5797 | pass 0.4968 / 0.5946 |
| hot ember share (ratio of render to poster) | pass 0.02529 / 0.02699 / 1.07 | pass 0.02529 / 0.02846 / 1.13 |
| brightness centroid distance | pass see report | pass see report |
| element boxes passing (luma + red share) | pass 13/13 | pass 13/13 |
| hash distance (of 64 bits) | aHash 10, dHash 14, pHash 22 | aHash 9, dHash 12, pHash 19 |

Both renders pass all checks. The reports are `poster/last-verify-half.json` and `poster/last-verify-full.json`.

### What this does and does not prove

* It proves the page has the poster's composition, light, color balance and element positions to within the tolerances above. It does not prove pixel equality. The poster is an image and the page is a live 3D scene, and the poster's droid and ghost are stylized differently from the 3D models.
* The tolerances were chosen before tuning, and one was refined after seeing results. The red share check is skipped for boxes that are nearly black in the poster, because the hue of near black pixels is not visible.
* The checks ran in software rendering (SwiftShader), so frame rate and smoothness were not measured. Check them on a real GPU.
* To run the checks again, run `npm run build`, serve the folder, run `node tools/capture.cjs out.png`, and then run `python3 tools/fingerprint.py verify poster/crimson-circuit-veil.fingerprint.json out.png`.
