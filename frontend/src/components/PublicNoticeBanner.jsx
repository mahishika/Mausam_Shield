import React from 'react'

export default function PublicNoticeBanner({ status, lang }) {
  if (!status || status.public_notice_stage === 'normal') return null

  const stageStyles = {
    started: 'bg-amber-50 border-amber-600 text-amber-950',
    contained: 'bg-sky-50 border-sky-700 text-sky-950',
    resolved: 'bg-emerald-50 border-emerald-700 text-emerald-950',
  }
  const style = stageStyles[status.public_notice_stage] || stageStyles.started
  const msg =
    lang === 'hi'
      ? status.public_notice_message_hi
      : status.public_notice_message_en

  return (
    <div className={`border-l-4 px-4 py-3 text-sm ${style}`} role="status">
      <div className="max-w-7xl mx-auto flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
        <div>
          <span className="font-bold uppercase tracking-wide mr-2">
            [{status.public_notice_stage}]
          </span>
          <span>{msg}</span>
        </div>
        <span className="text-xs font-semibold">
          {status.warnings_verified
            ? lang === 'hi'
              ? 'चेतावनियाँ: सत्यापित'
              : 'Warnings: Verified'
            : lang === 'hi'
              ? 'चेतावनियाँ: पुनः सत्यापन जारी'
              : 'Warnings: Under Verification'}
        </span>
      </div>
    </div>
  )
}
