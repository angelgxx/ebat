export interface Agent {
  id: string
  info: Record<string, string>
  created: number
  last_seen: number
  ip: string
  age_sec: number
  online: boolean
  short_id: string
}

export interface ResultItem {
  ID?: number
  id?: number
  agent_id?: string
  output: string
  created: number
}

export interface Listener {
  id: number
  name: string
  host: string
  port: number
  protocol: string
  cert_file: string
  key_file: string
  status: string
  running: boolean
  created: number
  started_at: number
  stopped_at: number
  error_msg: string
}

export interface StageInfo {
  dir: string
  dir_abs: string
  cover: string
  payload: string
  output: string
  cover_exists: boolean
  cover_size: number
  payload_exists: boolean
  payload_size: number
  output_exists: boolean
  output_size: number
  endpoint: string
}

export interface GlobalTask {
  ID: number
  Payload: string
  DedupeHash: string
  Created: number
}

export interface WSMessage {
  type: string
  agent_id?: string
  ip?: string
  info?: Record<string, string>
  output?: string
  ts?: number
}
