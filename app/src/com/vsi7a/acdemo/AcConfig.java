package com.vsi7a.acdemo;

final class AcConfig {
    // repo: Vsi7a/ACDemo. put apps.json and libs.json (signed, from tools/ac_tool.py) in the repo root, branch main.
    static final String BASE_URL = "https://raw.githubusercontent.com/Vsi7a/ACDemo/main/";
    static final String APPS_FILE = "apps.json";
    static final String LIBS_FILE = "libs.json";

    static final int HTTP_TIMEOUT_MS = 8000;
    static final int LIST_REFRESH_SEC = 300;     // re-download the signed lists
    static final int ENV_REFRESH_MIN_SEC = 90;   // re-scan installed packages, jittered
    static final int ENV_REFRESH_MAX_SEC = 240;
}
