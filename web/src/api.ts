export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {})
  if (init?.body && !(init.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers,
  })

  const text = await res.text()
  let data: any = null
  if (text) {
    try {
      data = JSON.parse(text)
    } catch {
      data = { error: text }
    }
  }

  if (!res.ok) {
    const msg = data?.error || `HTTP ${res.status}`
    throw new ApiError(msg, res.status)
  }
  return data as T
}

export function postJSON<T>(path: string, body: unknown): Promise<T> {
  return api<T>(path, { method: 'POST', body: JSON.stringify(body) })
}

export function uploadFile<T>(path: string, file: File): Promise<T> {
  const form = new FormData()
  form.append('file', file)
  return api<T>(path, { method: 'POST', body: form })
}

export interface BuildJob {
  id: string
  kind: string
  status: 'running' | 'done' | 'error'
  output: string
  result?: Record<string, unknown>
  error?: string
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms))
}

// Start a build job and poll its status until completion. The build itself
// runs in the background, so the initial POST returns immediately and a
// long compilation cannot be cut off by a proxy or browser fetch timeout.
export async function runBuildJob<T>(
  path: string,
  body: unknown,
  onOutput?: (output: string) => void,
): Promise<T & { output?: string }> {
  const started = await postJSON<T & { job_id?: string; status?: string }>(path, body)
  if (!started.job_id) {
    // Backwards compatibility with servers that still answer synchronously.
    return started
  }

  let lastOutput = ''
  let failures = 0
  for (;;) {
    await sleep(400)
    let job: BuildJob
    try {
      job = await api<BuildJob>(`/api/build/job?id=${encodeURIComponent(started.job_id)}`)
      failures = 0
    } catch (e) {
      failures += 1
      if (failures >= 5) throw e
      continue
    }
    if (job.output && job.output !== lastOutput) {
      lastOutput = job.output
      onOutput?.(lastOutput)
    }
    if (job.status === 'done') {
      return Object.assign({}, job.result || {}, { output: job.output }) as T & { output?: string }
    }
    if (job.status === 'error') {
      const err = new Error(job.error || 'build failed') as Error & { output?: string }
      err.output = job.output
      throw err
    }
  }
}

export function errorText(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e)
  const output = e instanceof Error ? (e as Error & { output?: string }).output : undefined
  if (output && output.trim()) {
    return `${output.trimEnd()}\n\n[!] ${msg}`
  }
  if (e instanceof TypeError && /fetch|network/i.test(msg)) {
    return `Нет соединения с API: ${msg}. Проверьте, что сервер запущен и доступен.`
  }
  return msg
}

export function relativeAge(sec: number): string {
  if (sec < 5) return 'только что'
  if (sec < 60) return `${sec}с назад`
  if (sec < 3600) return `${Math.floor(sec / 60)}м назад`
  if (sec < 86400) return `${Math.floor(sec / 3600)}ч назад`
  return `${Math.floor(sec / 86400)}д назад`
}

export function relativeTime(unixSeconds: number): string {
  const now = Math.floor(Date.now() / 1000)
  return relativeAge(Math.max(0, now - unixSeconds))
}

export function formatTime(unixSeconds: number): string {
  if (!unixSeconds) return '—'
  return new Date(unixSeconds * 1000).toLocaleString()
}

export function formatBytes(bytes: number): string {
  if (!bytes) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`
}
