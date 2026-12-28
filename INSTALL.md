# Installation (Windows 10, web browser only)

1. Open <https://script.google.com> and select **New project**.
2. Replace the content of `Code.gs` with `AbuseReporter.gs`.
3. In **Project Settings**, enable **Show "appsscript.json" manifest file in editor**.
4. Replace `appsscript.json` with `appsscript.json` and adjust `timeZone` if needed.
5. Select `processAndSendAbuseReports` and click **Run**. Grant the requested permissions.
6. Check the execution log. Nothing is sent while `DRY_RUN = true`.
7. When satisfied, set `var DRY_RUN = false;`.
8. In **Triggers**, add a time-driven trigger for `processAndSendAbuseReports` (e.g. every hour).

## Optional web trigger
1. In **Project Settings > Script Properties**, add `ABUSE_REPORTER_SECRET` with a long random value.
2. **Deploy > New deployment > Web app**, execute as **Me**.
3. Call `https://script.google.com/macros/s/<DEPLOYMENT_ID>/exec?token=<SECRET>`.

Anyone holding the URL and token can start a run. Never commit them.
