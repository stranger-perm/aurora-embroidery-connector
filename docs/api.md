# Local HTTP API, CLI and safety

The server binds HTTP to 127.0.0.1 (default 8768); it uses separate random bearer tokens for observer and controller. Tokens are stored locally in the state directory. Protect that directory and never publish tokens or journals. Requests from browser origins are refused. The API is not designed for exposure to the Internet.

| Method / path | Role | Purpose |
|---|---|---|
| GET /v1/status | observer | Machine and job state |
| GET /v1/settings | observer | Last genuinely acknowledged settings |
| GET /v1/design | observer | Observed design metadata |
| POST /v1/designs | controller | Stage validated base64 ZHS, returns sha256 |
| POST /v1/uploads | controller | Upload by design ID and unique intent UUID |
| GET /v1/uploads/{id} | observer | Poll job |
| POST /v1/calibrations | controller | Guarded one-shot calibration |
| GET /v1/calibrations/{id} | observer | Poll calibration |

Before enabling motion: physically stop sewing, close all competing clients, ensure carriage area clear, foot raised, needle at top dead center. Calibration additionally requires **no hoop installed**. The machine's status/hoop is checked immediately; operator confirmations cannot be inferred by software. Do not enable motion for unattended operation.

Restart standalone.py with --enable-motion only when supervised. Calibration requires the three confirmations:
```sh
python cli.py calibrate --confirm-hoop-removed --confirm-foot-raised --confirm-needle-up
```
Wait for successful result with `python cli.py job JOB_ID --calibration`. Install matching hoop and verify physical clearance. Stage offline-prepared ZHS:
```sh
python cli.py stage design.zhs
python cli.py upload DESIGN_SHA256 --confirm-replace --confirm-area-clear --confirm-foot-raised --confirm-needle-up
python cli.py job JOB_ID
```
Never rerun a timed-out motion request blindly. Inspect the machine; transfer acceptance is not proof of stitch quality. A successful upload does not start sewing. Last acknowledged settings are not guaranteed current; standalone does not change trimming by default.

For applications including ZigZag, send JSON using an HTTP client. Stage body: {"zhs_base64":"..."}; upload body includes design_id, intent_id, confirm_replace, confirm_area_clear, confirm_foot_raised, confirm_needle_up. Calibration body includes intent_id, confirm_hoop_removed, confirm_foot_raised, confirm_needle_up. All physical confirmation values must be true. Use distinct UUID intent per operator-approved action. Repeating the same intent retrieves the same job within that server process; after restarting, do not replay old intents.

