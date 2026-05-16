$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\.."
$env:PSL_BACKEND_URL = "http://127.0.0.1:8765"
$env:PSL_DESKTOP_MODE = "1"
$env:PSL_DESKTOP_PRIVACY = "1"
py -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --server.headless true --browser.gatherUsageStats false
