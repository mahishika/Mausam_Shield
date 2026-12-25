import React from 'react'
import { formatIST, formatRelativeTime } from '../utils/time'

export default function StatusPage({ t, status }) {
  if (!status) {
    return (
      <div className="bg-white border border-slate-300 rounded-xl p-5 text-sm">
        Loading public service status...
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <section className="bg-white border border-slate-300 rounded-xl p-5 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
          <h2 className="text-base font-bold text-[#0B3D91]">{t.statusTitle}</h2>
          <span className="text-xs text-slate-600">
            Last Sync: <strong>{formatRelativeTime(status.last_sync_at)}</strong>{' '}
            <span className="font-mono text-[11px]">({formatIST(status.last_sync_at)})</span>
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 mt-4 text-sm">
          <div className="border border-slate-200 rounded p-3 bg-slate-50">
            <div className="text-xs text-slate-500 uppercase font-semibold">
              {t.activeBackend}
            </div>
            <div className="font-bold text-slate-900 mt-1">
              {status.active_api}
            </div>
          </div>
          <div className="border border-slate-200 rounded p-3 bg-slate-50">
            <div className="text-xs text-slate-500 uppercase font-semibold">
              {t.warningsIntegrity}
            </div>
            <div
              className={`font-bold mt-1 ${
                status.warnings_verified ? 'text-emerald-700' : 'text-amber-700'
              }`}
            >
              {status.warnings_verified ? 'VERIFIED' : 'UNDER RE-VERIFICATION'}
            </div>
          </div>
          <div className="border border-slate-200 rounded p-3 bg-slate-50">
            <div className="text-xs text-slate-500 uppercase font-semibold">
              Public Notice Stage
            </div>
            <div className="font-bold uppercase text-slate-900 mt-1">
              {status.public_notice_stage}
            </div>
          </div>
          <div className="border border-slate-200 rounded p-3 bg-slate-50">
            <div className="text-xs text-slate-500 uppercase font-semibold">
              Served By
            </div>
            <div className="font-bold text-slate-900 mt-1">
              {status.served_by}
            </div>
          </div>
        </div>

        <div className="mt-4">
          <h3 className="text-xs font-bold uppercase tracking-wide text-slate-600 mb-2">
            {t.workingServices}
          </h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
            {Object.entries(status.services_working || {}).map(([k, ok]) => (
              <div
                key={k}
                className="border border-slate-200 rounded px-3 py-2 flex items-center justify-between bg-white"
              >
                <span className="font-medium text-slate-800">
                  {k.replace(/_/g, ' ')}
                </span>
                <span
                  className={`font-bold ${
                    ok ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {ok ? 'OPERATIONAL' : 'DEGRADED'}
                </span>
              </div>
            ))}
          </div>
        </div>
      </section>

      <section className="bg-white border border-slate-300 rounded p-4 shadow-xs">
        <h3 className="text-sm font-bold text-[#0B3D91] border-b border-slate-200 pb-2 mb-3">
          {t.noticesHistory}
        </h3>
        {!status.notices || status.notices.length === 0 ? (
          <p className="text-xs text-slate-600">
            No recent service incidents recorded.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-300 bg-slate-100 text-slate-700">
                  <th className="p-2">Notice ID</th>
                  <th className="p-2">Stage</th>
                  <th className="p-2">Started</th>
                  <th className="p-2">Contained</th>
                  <th className="p-2">Resolved</th>
                  <th className="p-2">Data Loss Status</th>
                  <th className="p-2">Exposure Claim</th>
                </tr>
              </thead>
              <tbody>
                {status.notices.map((n) => (
                  <tr key={n.id} className="border-b border-slate-200">
                    <td className="p-2 font-mono">MS-INC-{String(n.id).padStart(4, '0')}</td>
                    <td className="p-2 font-semibold uppercase">{n.stage}</td>
                    <td className="p-2 tabular-nums">{n.started_at}</td>
                    <td className="p-2 tabular-nums">{n.contained_at || '—'}</td>
                    <td className="p-2 tabular-nums">{n.resolved_at || '—'}</td>
                    <td className="p-2">{n.data_loss_status}</td>
                    <td className="p-2">
                      {n.data_exposure_claimed ? 'Admin-Approved Notice' : 'None Claimed'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
