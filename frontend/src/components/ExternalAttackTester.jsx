import React, { useState } from 'react'

const EXTERNAL_COMMANDS = [
  {
    id: 'sqli',
    title: 'SQL Injection (Blocked 403)',
    desc: 'Fires a real SQL injection payload from outside against the Gateway.',
    cmd: `curl -i -H "X-Forwarded-For: 203.0.113.91" "http://127.0.0.1:8080/api/weather?city=' OR 1=1 --"`,
  },
  {
    id: 'xss',
    title: 'XSS Script Attack (Blocked 403)',
    desc: 'Tries injecting a <script> tag into the weather endpoint.',
    cmd: `curl -i -H "X-Forwarded-For: 203.0.113.92" "http://127.0.0.1:8080/api/weather?city=<script>alert(1)</script>"`,
  },
  {
    id: 'redir',
    title: 'Phishing Redirect (Blocked 403)',
    desc: 'Tries redirecting citizens to an external untrusted domain.',
    cmd: `curl -i -H "X-Forwarded-For: 203.0.113.93" "http://127.0.0.1:8080/api/weather?next=https://evil.example.com"`,
  },
  {
    id: 'honeypot',
    title: 'Honeypot Trap /.env (IP Banned)',
    desc: 'Probes a fake secret file; triggers 404 + temporary IP ban.',
    cmd: `curl -i -H "X-Forwarded-For: 203.0.113.94" "http://127.0.0.1:8080/.env"`,
  },
  {
    id: 'flood',
    title: 'Traffic Flood (Rate Limit 429)',
    desc: 'Sends 65 rapid requests to trip the sliding-window limiter.',
    cmd: `for i in $(seq 1 65); do curl -s -H "X-Forwarded-For: 203.0.113.95" -o /dev/null -w "%{http_code} " "http://127.0.0.1:8080/api/weather"; done; echo`,
  },
  {
    id: 'deface',
    title: 'Real Radar Defacement (Auto-Heal ≤4s)',
    desc: 'Externally edits radar_india.svg — Monitor detects SHA-256 mismatch and restores the original automatically within ~4 seconds!',
    cmd: `echo '<svg><text>HACKED</text></svg>' > runtime/private/radar/radar_india.svg`,
  },
  {
    id: 'deny',
    title: 'Hidden Internal Route Probe (404)',
    desc: 'Tests deny-by-default firewall against unauthorized URL paths.',
    cmd: `curl -i -H "X-Forwarded-For: 203.0.113.96" "http://127.0.0.1:8080/api/internal-secret"`,
  },
  {
    id: 'healthy',
    title: 'Normal Citizen Request (200 OK)',
    desc: 'Check the response header X-Mausam-Served-By during failover!',
    cmd: `curl -I "http://127.0.0.1:8080/api/weather?city=New+Delhi"`,
  },
]

export default function ExternalAttackTester() {
  const [copied, setCopied] = useState('')

  function copyCmd(id, cmd) {
    navigator.clipboard?.writeText(cmd)
    setCopied(id)
    setTimeout(() => setCopied(''), 1800)
  }

  return (
    <details className="bg-white border border-slate-300 rounded-xl shadow-xs overflow-hidden">
      <summary className="px-4 py-3 cursor-pointer flex items-center justify-between bg-slate-50 hover:bg-slate-100 select-none">
        <div>
          <span className="text-xs font-bold uppercase tracking-wide text-[#0B3D91]">
            Run a Real External Attack (Live Terminal Demo)
          </span>
          <span className="ml-2 text-xs text-slate-600">
            — Copy any command, run in Terminal, watch the live flow above light up automatically
          </span>
        </div>
        <span className="text-[11px] font-semibold text-slate-500">Show / Hide</span>
      </summary>
      <div className="p-4 grid grid-cols-1 md:grid-cols-2 gap-3 border-t border-slate-200">
        {EXTERNAL_COMMANDS.map((item) => (
          <div
            key={item.id}
            className="border border-slate-200 rounded-lg p-3 bg-slate-50 flex flex-col justify-between gap-2"
          >
            <div>
              <div className="text-xs font-bold text-slate-900">{item.title}</div>
              <div className="text-[11px] text-slate-600 mt-0.5">{item.desc}</div>
            </div>
            <div className="flex items-start gap-2">
              <code className="flex-1 text-[10px] font-mono bg-slate-900 text-emerald-300 px-2.5 py-1.5 rounded break-all">
                {item.cmd}
              </code>
              <button
                type="button"
                onClick={() => copyCmd(item.id, item.cmd)}
                className="shrink-0 px-2.5 py-1.5 rounded text-[11px] font-semibold bg-[#0B3D91] text-white hover:bg-blue-900 cursor-pointer"
              >
                {copied === item.id ? 'Copied!' : 'Copy'}
              </button>
            </div>
          </div>
        ))}
      </div>
    </details>
  )
}
