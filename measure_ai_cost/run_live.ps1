# LogFinder AI 비용 실측 (유료, 예상 최대 약 $12). D:\LogFinder_Test\ai_cost_1207 에서 PowerShell로 실행:
#   powershell -ExecutionPolicy Bypass -File .\run_live.ps1
# 키는 사용자 환경변수 ANTHROPIC_API_KEY를 이 창에만 넘긴다(화면·파일에 찍지 않음). AI 캐시는 끈다.
Set-Location $PSScriptRoot
$env:ANTHROPIC_API_KEY = [Environment]::GetEnvironmentVariable('ANTHROPIC_API_KEY','User')
$env:PYTHONUTF8 = '1'
Remove-Item Env:LOGSIGHT_AI_CACHE -ErrorAction SilentlyContinue
$L = 'labeled'
$CTFENV = 'repo/lab/ctf/environment.json'
$start = Get-Date
.\.venv\Scripts\python measure_ai_savings.py --repo repo --out out_live --count --live --raw-chunk `
  --data web=repo/samples/web/logs `
  --data combined=repo/samples/combined `
  --data secgym_campaigns=$L/secgym_campaigns `
  --data secgym_7d_2h=$L/secgym_7d_2h `
  --data "ctf_noflow=ctf/analyze/aws/cloudtrail,ctf/analyze/aws/alb,ctf/analyze/aws/waf,ctf/analyze/hosts@$CTFENV" `
  --data "ctf_rehearsal=ctf/analyze/aws,ctf/analyze/hosts@$CTFENV" 2>&1 | Tee-Object -FilePath out_live_log.txt
"걸린 시간: $((Get-Date) - $start)" | Tee-Object -FilePath out_live_log.txt -Append
