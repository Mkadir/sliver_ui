import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { api } from '../lib/api'
import { base64ToBytes, gzipBytes, gzName, triggerDownload } from '../lib/binary'
import {
  c2TypeFromJob,
  defaultC2Port,
  formatListenerOption,
  matchC2Job,
  parseC2Url,
  suggestC2Host,
} from '../lib/c2'
import { HTTP_C2_TEMPLATES, PREFERRED_HTTP_C2_PROFILE } from '../lib/httpC2Templates'
import { implantHashes, rememberImplantHash, shortHash } from '../lib/artifactHash'
import { stealthPreset } from '../lib/implantPresets'
import { DONOR_PRESETS } from '../lib/donorPresets'
import { formatBytes, implantSizes, rememberImplantSize } from '../lib/artifactSize'
import type {
  BuildManifestEntry,
  CompilerInfo,
  DonorReport,
  ExternalBuilder,
  ImplantBuild,
  ImplantConfig,
  ImplantProfile,
  Job,
  OpsecReport,
  Session,
} from '../lib/types'
import C2JobStatus from '../components/C2JobStatus'
import ConfirmDialog from '../components/common/ConfirmDialog'
import { useToast } from '../components/common/Toast'
import './pages.css'

const OS_ARCHES: { os: string; arches: string[] }[] = [
  { os: 'windows', arches: ['amd64', '386', 'arm64'] },
  { os: 'linux', arches: ['amd64', '386', 'arm64', 'arm'] },
  { os: 'darwin', arches: ['amd64', 'arm64'] },
  { os: 'freebsd', arches: ['amd64', '386', 'arm64', 'arm'] },
]

const C2_TYPES = ['mtls', 'http', 'https', 'dns', 'wireguard']

// Per-OS output formats, mirroring sliver-client's format options. `service`
// is Windows-only; `shellcode` is Windows/Linux/macOS; `shared` applies to
// every OS. Sending an unsupported format to the server would either fail or
// get silently forced back to exe, so the dropdown only offers what the
// target OS actually supports.
const FORMATS: Record<string, string[]> = {
  windows: ['exe', 'service', 'shellcode', 'shared'],
  linux: ['exe', 'shared', 'shellcode'],
  darwin: ['exe', 'shared', 'shellcode'],
  freebsd: ['exe', 'shared'],
}

// Sliver names the WireGuard listener job "wg" while the build form calls the
// transport "wireguard"; the other transports share their job name.
function listenerJobName(type: string): string {
  return type === 'wireguard' ? 'wg' : type
}

function defaultFormat(): string {
  // EXE is the smallest first drop and needs no cgo/cross-compiler; operators
  // pick `shared` explicitly when they want a DLL for Loaders/RDI.
  return 'exe'
}

// Sliver stores the output format as an enum name (clientpb.OutputFormat);
// the form uses short names.
const FORMAT_FROM_SERVER: Record<string, string> = {
  EXECUTABLE: 'exe',
  SERVICE: 'service',
  SHELLCODE: 'shellcode',
  SHARED_LIB: 'shared',
}

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => {
      const result = reader.result as string
      resolve(result.split(',')[1] || '')
    }
    reader.onerror = reject
    reader.readAsDataURL(file)
  })
}

export default function ImplantsPage() {
  const [builds, setBuilds] = useState<ImplantBuild[]>([])
  const [profiles, setProfiles] = useState<ImplantProfile[]>([])
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [generating, setGenerating] = useState(false)
  const [profileName, setProfileName] = useState('')

  const [name, setName] = useState('OneDriveUpdater')
  const [os, setOs] = useState('windows')
  const [arch, setArch] = useState('amd64')
  const [format, setFormat] = useState('exe')
  const [c2Type, setC2Type] = useState('mtls')
  const [c2Host, setC2Host] = useState('')
  const [c2Port, setC2Port] = useState('8888')
  /** Selected live listener job ID, or '' for manual type/host/port. */
  const [listenerId, setListenerId] = useState<string>('')
  /** When true, host is filled from listener domain / session / server IPs. */
  const [hostAuto, setHostAuto] = useState(true)
  const [callbackHosts, setCallbackHosts] = useState<string[]>([])
  const [reconInterval, setReconInterval] = useState('60')
  const [jitter, setJitter] = useState('20')
  // Sliver's own default (1000) makes a beacon exit after ~17 h of failed
  // reconnects; a lab teamserver that is off overnight then kills every
  // implant. Keep implants retrying far longer by default.
  const [maxErrors, setMaxErrors] = useState('100000')
  const [isBeacon, setIsBeacon] = useState(false)
  // Default off: garble (-literals -tiny) OOMs / never finishes on ~1GB VPS.
  // Operators on larger hosts can enable Obfuscate / Polymorph explicitly.
  const [obfuscate, setObfuscate] = useState(false)
  const [polymorph, setPolymorph] = useState(false)
  const [debug, setDebug] = useState(false)
  const [evasion, setEvasion] = useState(false)
  const [sgnEnabled, setSgnEnabled] = useState(false)
  const [shellcodeEntropy, setShellcodeEntropy] = useState(2)
  const [shellcodeBypass, setShellcodeBypass] = useState(1)
  const [shellcodeExitOpt, setShellcodeExitOpt] = useState(3)
  const [replaceExisting, setReplaceExisting] = useState(false)
  const [continueLoaders, setContinueLoaders] = useState<{ name: string } | null>(null)
  const [httpC2Profile, setHttpC2Profile] = useState(PREFERRED_HTTP_C2_PROFILE)
  const [httpC2Profiles, setHttpC2Profiles] = useState<string[]>([PREFERRED_HTTP_C2_PROFILE])
  const [blendPreset, setBlendPreset] = useState('updater')
  const [blendPresets, setBlendPresets] = useState<string[]>([])
  const [blendSeed, setBlendSeed] = useState(() => Math.random().toString(16).slice(2, 10))
  const [blendBusy, setBlendBusy] = useState(false)
  const [blendSaving, setBlendSaving] = useState(false)
  const [blendWarnings, setBlendWarnings] = useState<string[]>([])
  const [blended, setBlended] = useState<{
    config: unknown
    name: string
    ua: string
    nonce: number
    paths: string
    ext: string
  } | null>(null)
  const [trafficEncodersEnabled, setTrafficEncodersEnabled] = useState(false)
  const [trafficEncoders, setTrafficEncoders] = useState<string[]>([])
  const [selectedEncoders, setSelectedEncoders] = useState<string[]>([])
  const [limitDomainJoined, setLimitDomainJoined] = useState(false)
  const [limitHostname, setLimitHostname] = useState('')
  const [limitUsername, setLimitUsername] = useState('')
  const [limitDatetime, setLimitDatetime] = useState('')
  const [limitFileExists, setLimitFileExists] = useState('')
  const [limitLocale, setLimitLocale] = useState('')
  const [externalBuilderName, setExternalBuilderName] = useState('')
  const [canaryDomains, setCanaryDomains] = useState('')
  const [opsecReport, setOpsecReport] = useState<OpsecReport | null>(null)
  const [manifestBuilds, setManifestBuilds] = useState<BuildManifestEntry[]>([])
  const [spoofBuildName, setSpoofBuildName] = useState('')
  const [spoofSource, setSpoofSource] = useState<File | null>(null)
  const [spoofIcon, setSpoofIcon] = useState<File | null>(null)
  const [spoofing, setSpoofing] = useState(false)
  const [donor, setDonor] = useState<DonorReport | null>(null)
  const [donorBusy, setDonorBusy] = useState(false)
  const [spoofVary, setSpoofVary] = useState(true)
  const [donorError, setDonorError] = useState('')
  const [hashes, setHashes] = useState<Record<string, string>>(() => implantHashes())
  const [sizes, setSizes] = useState<Record<string, number>>(() => implantSizes())
  const [lastHash, setLastHash] = useState<{ name: string; sha256: string; collision?: string } | null>(null)
  const [extBuilders, setExtBuilders] = useState<ExternalBuilder[]>([])
  const [serviceNameHint, setServiceNameHint] = useState('OneDrive Updator Service')
  const [serviceDescHint, setServiceDescHint] = useState('Provides update support for Microsoft OneDrive.')
  const [deleting, setDeleting] = useState<{ kind: 'build' | 'profile'; name: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [compiler, setCompiler] = useState<CompilerInfo | null>(null)
  const [sessions, setSessions] = useState<Session[]>([])
  const [jobs, setJobs] = useState<Job[]>([])
  const { t } = useTranslation()
  const toast = useToast()

  const osSummary = useMemo(() => {
    const m = new Map<string, number>()
    for (const b of builds) {
      const key = b.OS || 'unknown'
      m.set(key, (m.get(key) || 0) + 1)
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1])
  }, [builds])

  const load = async () => {
    try {
      const data = await api.builders()
      setBuilds(data.builders || [])
      setError('')
    } catch (e) {
      setError((e as Error).message)
    }
    void api
      .buildManifest(10)
      .then((r) => setManifestBuilds(r.builds || []))
      .catch(() => setManifestBuilds([]))
  }

  const loadProfiles = async () => {
    try {
      const data = await api.implantProfiles()
      setProfiles(data.profiles || [])
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const loadCompiler = async () => {
    try {
      setCompiler(await api.compiler())
    } catch {
      setCompiler(null)
    }
  }

  const loadDetect = async () => {
    try {
      const [s, j, eb, info] = await Promise.all([
        api.sessions(),
        api.jobs(),
        api.externalBuilders(),
        api.info(),
      ])
      setSessions(s.sessions || [])
      setJobs(j.jobs || [])
      setExtBuilders(eb.builders || [])
      setCallbackHosts(info.callback_hosts || [])
    } catch {
      // best-effort: keep the previous detection when the server is unreachable
    }
  }

  const recordHash = (name: string, sha256?: string, collision?: string) => {
    if (!sha256 || !name) return
    const coll = rememberImplantHash(name, sha256) || collision
    setHashes(implantHashes())
    setLastHash({ name, sha256, collision: coll })
  }

  const recordSize = (name: string, bytes?: number) => {
    if (!name || !bytes) return
    rememberImplantSize(name, bytes)
    setSizes(implantSizes())
  }

  const blendProfile = async () => {
    setBlendBusy(true)
    try {
      const res = await api.blendC2Profile({ seed: blendSeed, preset: blendPreset })
      setBlendPresets(res.presets)
      setBlendWarnings(res.warnings)
      const cfg = res.config as {
        Name?: string
        ImplantConfig?: {
          UserAgent?: string
          NonceQueryLength?: number
          PathSegments?: { Value?: string }[]
          Extensions?: string[]
        }
      }
      const ic = cfg.ImplantConfig || {}
      setBlended({
        config: res.config,
        name: cfg.Name || '',
        ua: ic.UserAgent || '',
        nonce: ic.NonceQueryLength || 0,
        paths: (ic.PathSegments || [])
          .map((s) => s.Value)
          .filter(Boolean)
          .join('/'),
        ext: (ic.Extensions || []).join(' '),
      })
    } catch (e) {
      setMessage(t('implants.failed', { msg: (e as Error).message }))
    } finally {
      setBlendBusy(false)
    }
  }

  const saveBlendedProfile = async () => {
    if (!blended) return
    setBlendSaving(true)
    try {
      await api.saveHttpC2Profile(blended.config, false)
      const res = await api.httpC2Profiles()
      const names = (res.profiles || []).map((p) => p.name).filter(Boolean)
      setHttpC2Profiles(names)
      if (blended.name && names.includes(blended.name)) setHttpC2Profile(blended.name)
      toast.push('success', t('implants.httpC2BlendSaved', { name: blended.name }))
    } catch (e) {
      setMessage(t('implants.failed', { msg: (e as Error).message }))
    } finally {
      setBlendSaving(false)
    }
  }

  const loadOpsecOptions = async () => {
    try {
      const [profiles, encoders] = await Promise.all([api.httpC2Profiles(), api.trafficEncoders()])
      let names = (profiles.profiles || []).map((p) => p.name).filter(Boolean)
      if (!names.includes(PREFERRED_HTTP_C2_PROFILE) && HTTP_C2_TEMPLATES[PREFERRED_HTTP_C2_PROFILE]) {
        try {
          await api.saveHttpC2Profile(HTTP_C2_TEMPLATES[PREFERRED_HTTP_C2_PROFILE], false)
          names = [...names, PREFERRED_HTTP_C2_PROFILE]
        } catch {
          /* teamserver may already have it, or RPC may refuse; generate still blocks default */
        }
      }
      const usable = names.filter((n) => n.toLowerCase() !== 'default')
      setHttpC2Profiles(usable.length ? usable : names)
      const next = usable.includes(httpC2Profile)
        ? httpC2Profile
        : usable.includes(PREFERRED_HTTP_C2_PROFILE)
          ? PREFERRED_HTTP_C2_PROFILE
          : usable[0] || ''
      if (next && next !== httpC2Profile) setHttpC2Profile(next)
      setTrafficEncoders((encoders.encoders || []).map((e) => e.name))
    } catch {
      setHttpC2Profiles([PREFERRED_HTTP_C2_PROFILE])
      setTrafficEncoders([])
    }
  }

  useEffect(() => {
    load()
    loadProfiles()
    loadCompiler()
    loadDetect()
    loadOpsecOptions()
    const t = setInterval(load, 3000)
    const td = setInterval(loadDetect, 5000)
    return () => {
      clearInterval(t)
      clearInterval(td)
    }
  }, [])

  const selectedJob = useMemo(
    () => (listenerId ? jobs.find((j) => String(j.ID) === listenerId) : undefined),
    [jobs, listenerId],
  )

  const suggestedHost = useMemo(
    () =>
      suggestC2Host({
        job: selectedJob || jobs.find((j) => j.Name.toLowerCase() === listenerJobName(c2Type)),
        sessions,
        callbackHosts,
      }),
    [selectedJob, jobs, c2Type, sessions, callbackHosts],
  )

  // Auto-pick a live listener once (prefer mtls, then current type, then first).
  useEffect(() => {
    if (!jobs.length) return
    if (listenerId === 'manual') return
    if (listenerId && jobs.some((j) => String(j.ID) === listenerId)) return
    const prefer = ['mtls', listenerJobName(c2Type), 'https', 'http']
    let pick = jobs.find((j) => prefer.includes((j.Name || '').toLowerCase()))
    if (!pick) pick = jobs[0]
    if (!pick) return
    setListenerId(String(pick.ID))
    setC2Type(c2TypeFromJob(pick))
    setC2Port(String(pick.Port))
  }, [jobs, listenerId, c2Type])

  useEffect(() => {
    if (!hostAuto || !suggestedHost) return
    if (c2Host === suggestedHost) return
    setC2Host(suggestedHost)
  }, [hostAuto, suggestedHost, c2Host])

  // OPSEC scorecard for the current form state. Offline endpoint (pure logic),
  // debounced so typing in the interval field does not spam it.
  useEffect(() => {
    const timer = setTimeout(() => {
      void api
        .opsecScore({
          protocols: [c2Type],
          interval: Number(reconInterval) || 0,
          jitter: Number(jitter) || 0,
          beacon: isBeacon,
          format,
          debug,
          evasion,
          obfuscate,
          replace_existing: replaceExisting,
          http_c2_profile: httpC2Profile,
          canary_domains: canaryDomains.split(/[,\s]+/).filter(Boolean).length,
          limit_hostname: limitHostname,
          limit_domain_joined: limitDomainJoined,
          name,
        })
        .then(setOpsecReport)
        .catch(() => setOpsecReport(null))
    }, 350)
    return () => clearTimeout(timer)
  }, [
    c2Type,
    reconInterval,
    jitter,
    isBeacon,
    format,
    debug,
    evasion,
    obfuscate,
    replaceExisting,
    httpC2Profile,
    canaryDomains,
    limitHostname,
    limitDomainJoined,
    name,
  ])

  const refreshManifest = () => {
    void api
      .buildManifest(10)
      .then((r) => setManifestBuilds(r.builds || []))
      .catch(() => setManifestBuilds([]))
  }

  const currentOS = OS_ARCHES.find((o) => o.os === os)
  const formatOptions = FORMATS[os] || ['exe']

  const formatLabel = (f: string) =>
    f === 'exe'
      ? 'EXE'
      : f === 'service'
        ? t('implants.formatService')
        : f === 'shellcode'
          ? t('implants.formatShellcode')
          : t('implants.formatShared')

  const buildConfig = (): Partial<ImplantConfig> => ({
    name,
    os,
    arch,
    format,
    target: os,
    transport: c2Type,
    c2: [{ address: `${c2Host}:${c2Port}`, protocol: c2Type }],
    mtls: c2Type === 'mtls',
    http: c2Type === 'http' || c2Type === 'https',
    dns: c2Type === 'dns',
    wireguard: c2Type === 'wireguard',
    interval: Number(reconInterval),
    jitter: Number(jitter),
    is_beacon: isBeacon,
    debug,
    evasion,
    obfuscate,
    polymorph,
    maxConnectionErrors: Number(maxErrors) || 100000,
    limitDomainJoined,
    http_c2_profile: httpC2Profile,
    auto_blend_preset: httpC2Profile ? undefined : blendPreset,
    traffic_encoders_enabled: trafficEncodersEnabled,
    traffic_encoders: trafficEncodersEnabled ? selectedEncoders : [],
    limit_hostname: limitHostname || undefined,
    limit_username: limitUsername || undefined,
    limit_datetime: limitDatetime || undefined,
    limit_file_exists: limitFileExists || undefined,
    limit_locale: limitLocale || undefined,
    external_builder_name: externalBuilderName || undefined,
    sgn_enabled: format === 'shellcode' ? sgnEnabled : false,
    shellcode_entropy: format === 'shellcode' ? (polymorph && shellcodeEntropy < 3 ? 3 : shellcodeEntropy) : undefined,
    shellcode_bypass: format === 'shellcode' ? shellcodeBypass : undefined,
    shellcode_exitopt: format === 'shellcode' ? shellcodeExitOpt : undefined,
    shellcode_encoder: format === 'shellcode' && sgnEnabled ? 'SHIKATA_GA_NAI' : undefined,
    replace_existing: replaceExisting,
    canary_domains:
      externalBuilderName || !canaryDomains
        ? undefined
        : canaryDomains.split(/[,\s]+/).map((d) => d.trim()).filter(Boolean),
  })

  const nameAlreadyUsed = useMemo(() => {
    const n = name.trim().toLowerCase()
    if (!n) return false
    const base = n.replace(/\.[^.]+$/, '')
    return builds.some((b) => {
      const bn = (b.Name || '').toLowerCase()
      const bb = bn.replace(/\.[^.]+$/, '')
      return bn === n || bb === base || bn === base || bb === n
    })
  }, [builds, name])

  const typedC2Url = `${c2Type}://${c2Host}:${c2Port}`
  const typedC2Missing =
    jobs.length > 0 && Boolean(c2Host.trim()) && Boolean(c2Port.trim()) && !matchC2Job(typedC2Url, jobs)

  const saveProfile = async () => {
    if (!profileName) return
    if (httpC2Blocked) {
      setMessage(t('implants.httpC2DefaultBlocked'))
      return
    }
    setMessage('')
    try {
      await api.saveImplantProfile({ name: profileName, is_beacon: isBeacon, config: buildConfig() })
      setMessage(t('profiles.saved', { name: profileName }))
      setProfileName('')
      loadProfiles()
    } catch (e) {
      setMessage(t('profiles.failed', { msg: (e as Error).message }))
    }
  }

  const deleteProfile = async (p: ImplantProfile) => {
    setBusy(true)
    try {
      await api.deleteImplantProfile(p.Name)
      setDeleting(null)
      toast.push('success', t('profiles.deleted', { name: p.Name }))
      loadProfiles()
    } catch (e) {
      toast.push('error', t('profiles.failed', { msg: (e as Error).message }))
    } finally {
      setBusy(false)
    }
  }

  // 复用:将 profile 的配置载入生成表单
  const loadProfile = (p: ImplantProfile) => {
    const cfg = p.Config
    if (!cfg) return
    setName(p.Name)
    if (cfg.OS) setOs(cfg.OS)
    if (cfg.Arch) setArch(cfg.Arch)
    if (cfg.Format) {
      const fmt = FORMAT_FROM_SERVER[cfg.Format.toUpperCase()]
      if (fmt && (FORMATS[cfg.OS] || []).includes(fmt)) setFormat(fmt)
    }
    const c2 = cfg.C2?.[0]
    if (c2?.URL) {
      const { proto, host, port } = parseC2Url(c2.URL)
      setC2Type(proto)
      if (host) setC2Host(host)
      if (port) setC2Port(port)
    }
    if (cfg.Interval) setReconInterval(String(cfg.Interval))
    if (cfg.Jitter !== undefined) setJitter(String(cfg.Jitter))
    if (cfg.MaxConnectionErrors) setMaxErrors(String(cfg.MaxConnectionErrors))
    setIsBeacon(!!cfg.IsBeacon)
    if (cfg.Obfuscate !== undefined) setObfuscate(cfg.Obfuscate)
    if (cfg.Debug !== undefined) setDebug(cfg.Debug)
    if (cfg.Evasion !== undefined) setEvasion(cfg.Evasion)
    if (cfg.HTTPC2ConfigName) setHttpC2Profile(cfg.HTTPC2ConfigName)
    if (cfg.TrafficEncodersEnabled !== undefined) setTrafficEncodersEnabled(cfg.TrafficEncodersEnabled)
    if (cfg.LimitDomainJoined !== undefined) setLimitDomainJoined(cfg.LimitDomainJoined)
    setLimitDatetime(cfg.LimitDatetime || '')
    setLimitFileExists(cfg.LimitFileExists || '')
    setLimitLocale(cfg.LimitLocale || '')
    setCanaryDomains((cfg.CanaryDomains || []).join(', '))
    setMessage(t('profiles.loaded', { name: p.Name }))
  }

  // Only an explicit stock "default" profile is blocked; an empty selection now
  // means "auto-blend per build" (backend blends + saves a seeded profile).
  const httpC2Blocked =
    (c2Type === 'http' || c2Type === 'https') && httpC2Profile.toLowerCase() === 'default'

  const generate = async () => {
    if (httpC2Blocked) {
      setMessage(t('implants.httpC2DefaultBlocked'))
      return
    }
    if (!c2Host.trim()) {
      setMessage(t('implants.c2HostRequired'))
      return
    }
    setGenerating(true)
    setMessage('')
    setContinueLoaders(null)
    try {
      const cfg = buildConfig()
      const res = await api.generate(cfg)
      if (res.pending) {
        setMessage(t('implants.pendingExternal', { id: res.build_id || '' }))
      } else {
        if (res.success && res.data) {
          triggerDownload(res.name || name, base64ToBytes(res.data))
        }
        if (res.success) recordHash(res.name || name, res.sha256, res.collision_with)
        if (res.success) recordSize(res.name || name, res.size)
        if (res.success) refreshManifest()
        if (res.success && res.manifest_warnings?.length) {
          // Local uniqueness guard: same build name or identical bytes already
          // exist on this UI host — say it out loud instead of silently reusing.
          toast.push('info', res.manifest_warnings.join(' · '))
        }
        if (res.success && (format === 'shared' || format === 'shellcode')) {
          setContinueLoaders({ name: res.name || name })
          setMessage(t('implants.generatedContinue', { msg: res.message }))
        } else {
          setMessage(
            res.success ? t('implants.generated', { msg: res.message }) : t('implants.failed', { msg: res.message }),
          )
        }
      }
      load()
    } catch (e) {
      setMessage(t('implants.failed', { msg: (e as Error).message }))
    } finally {
      setGenerating(false)
    }
  }

  const downloadBuild = async (b: ImplantBuild, gz = false) => {
    setMessage('')
    try {
      const res = await api.regenerate(b.Name)
      if (res.data) {
        const name = res.name || b.Name
        const bytes = base64ToBytes(res.data)
        recordHash(name, res.sha256, res.collision_with)
        recordSize(name, res.size)
        if (gz) {
          // Smaller first drop; the implant bytes are unchanged.
          const packed = await gzipBytes(bytes)
          triggerDownload(gzName(name), packed)
          setMessage(
            t('implants.downloadedGz', {
              name: gzName(name),
              size: formatBytes(packed.byteLength),
              original: formatBytes(res.size || bytes.byteLength),
            }),
          )
        } else {
          triggerDownload(name, bytes)
        }
      } else {
        setMessage(t('implants.failed', { msg: 'no file data returned' }))
      }
    } catch (e) {
      setMessage(t('implants.failed', { msg: (e as Error).message }))
    }
  }

  const regenerateBuild = async (b: ImplantBuild) => {
    setMessage('')
    try {
      const res = await api.regenerate(b.Name)
      if (res.success) recordHash(res.name || b.Name, res.sha256, res.collision_with)
      if (res.success) recordSize(res.name || b.Name, res.size)
      setMessage(
        res.success ? t('implants.regenerated', { name: b.Name }) : t('implants.failed', { msg: res.message }),
      )
      load()
    } catch (e) {
      setMessage(t('implants.failed', { msg: (e as Error).message }))
    }
  }

  const deleteBuild = async (b: ImplantBuild) => {
    setBusy(true)
    try {
      await api.deleteImplantBuild(b.Name)
      setDeleting(null)
      toast.push('success', t('implants.deleted', { name: b.Name }))
      load()
    } catch (e) {
      toast.push('error', t('implants.failed', { msg: (e as Error).message }))
    } finally {
      setBusy(false)
    }
  }

  const windowsPeBuilds = builds.filter(
    (b) => (b.OS || b.ImplantConfig?.OS || '').toLowerCase() === 'windows',
  )

  const inspectDonorFile = async (file: File | null) => {
    setSpoofSource(file)
    setDonor(null)
    setDonorError('')
    if (!file) return
    setDonorBusy(true)
    try {
      const data_b64 = await fileToBase64(file)
      setDonor(await api.inspectDonor({ data_b64 }))
    } catch (e) {
      setDonorError((e as Error).message)
    } finally {
      setDonorBusy(false)
    }
  }

  const donorCloneable = !donor || donor.resource_types.length > 0

  const spoofApply = async () => {
    const target = spoofBuildName || windowsPeBuilds[0]?.Name || ''
    if (!target || !spoofSource) return
    setSpoofing(true)
    try {
      let source_b64 = await fileToBase64(spoofSource)
      if (spoofVary) {
        // Same donor cloned onto two builds must not carry identical version
        // numbers: rewrite the numeric tail in place (seeded by the build name).
        const varied = await api.varyDonor({ data_b64: source_b64, seed: target })
        source_b64 = varied.data_b64
        if (varied.changes.length > 0) {
          toast.push(
            'info',
            t('implants.spoofVaryDone', {
              count: varied.changes.length,
              from: varied.changes[0].old,
              to: varied.changes[0].new,
            }),
          )
        }
      }
      const icon_b64 = spoofIcon ? await fileToBase64(spoofIcon) : undefined
      await api.spoofMetadata(target, {
        source_name: spoofSource.name,
        source_b64,
        icon_name: spoofIcon?.name,
        icon_b64,
      })
      toast.push('success', t('implants.spoofDone', { name: target }))
    } catch (e) {
      setMessage(t('implants.failed', { msg: (e as Error).message }))
    } finally {
      setSpoofing(false)
    }
  }

  return (
    <div className="page">
      <div className="page-header">
        <div>
          <div className="page-title">{t('implants.title')}</div>
          <div className="page-sub">{t('implants.sub', { count: builds.length })}</div>
        </div>
        <div className="toolbar">
          <button type="button" className="btn" onClick={load}>
            {t('common.refresh')}
          </button>
        </div>
      </div>
      {error && <div className="error-banner">{error}</div>}
      {message && (
        <div className="success-banner">
          {message}
          {continueLoaders && (
            <>
              {' '}
              <Link to={`/loaders?build=${encodeURIComponent(continueLoaders.name)}`}>
                {t('implants.continueLoaders')}
              </Link>
            </>
          )}
        </div>
      )}
      {lastHash && (
        <div className="success-banner">
          {t('implants.lastHash', { name: lastHash.name, hash: shortHash(lastHash.sha256) })}
          {lastHash.collision && (
            <div className="form-hint warn-hint">{t('implants.collision', { other: lastHash.collision })}</div>
          )}
        </div>
      )}

      {compiler && (
        <div className="compiler-strip">
          <span className="compiler-tag">
            {t('implants.compiler')}: {compiler.GOOS}/{compiler.GOARCH}
          </span>
          <span className="compiler-tag mono">{compiler.Targets?.length || 0} targets</span>
          <span className="compiler-tag mono">{compiler.CrossCompilers?.length || 0} cross-compilers</span>
          {compiler.CrossCompilers?.map((cc) => (
            <span key={`${cc.TargetGOOS}/${cc.TargetGOARCH}`} className="compiler-tag mono">
              {cc.TargetGOOS}/{cc.TargetGOARCH}
            </span>
          ))}
        </div>
      )}
      {extBuilders.length > 0 && (
        <div className="compiler-strip">
          <span className="compiler-tag">{t('implants.extBuilders')}</span>
          {extBuilders.map((b) => (
            <span key={`${b.name}-${b.operator_name}`} className="compiler-tag mono" title={(b.targets || []).join(', ')}>
              {t('implants.extBuilderLine', {
                name: b.name || 'builder',
                operator: b.operator_name || '—',
                target: `${b.goos}/${b.goarch}`,
              })}
            </span>
          ))}
        </div>
      )}

      {builds.length > 0 && (
        <div className="dash-stats build-summary">
          <button type="button" className="dash-stat" onClick={() => {}}>
            <div className="dash-stat-value mono">{builds.length}</div>
            <div className="dash-stat-label">{t('implants.totalBuilds')}</div>
          </button>
          {osSummary.map(([osName, count]) => (
            <button type="button" key={osName} className="dash-stat" onClick={() => {}}>
              <div className="dash-stat-value mono">{count}</div>
              <div className="dash-stat-label">{osName}</div>
            </button>
          ))}
        </div>
      )}

      <div className="card card-flush">
        <table className="data">
          <thead>
            <tr>
              <th>{t('implants.thName')}</th>
              <th>{t('implants.thOsArch')}</th>
              <th>{t('implants.thFormat')}</th>
              <th>{t('implants.thHash')}</th>
              <th>{t('implants.thSize')}</th>
              <th>{t('implants.thC2')}</th>
              <th>{t('implants.thInterval')}</th>
              <th>{t('implants.thObfuscated')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {builds.length === 0 && (
              <tr>
                <td colSpan={9} className="empty">
                  {t('implants.empty')}
                </td>
              </tr>
            )}
            {builds.map((b) => (
              <tr key={b.Name}>
                <td className="mono">{b.Name}</td>
                <td>
                  <span className="badge blue">
                    {b.OS}/{b.Arch}
                  </span>
                </td>
                <td>{b.ImplantConfig?.Format || '-'}</td>
                <td className="mono" title={hashes[b.Name] || ''}>
                  {hashes[b.Name] ? shortHash(hashes[b.Name]) : '—'}
                </td>
                <td className="mono">{formatBytes(sizes[b.Name])}</td>
                <td>
                  {(b.ImplantConfig?.C2 || []).length === 0
                    ? '-'
                    : (b.ImplantConfig?.C2 || []).map((c) => (
                        <div key={c.URL} className="c2-cell">
                          <span className="mono">{c.URL}</span>
                          <C2JobStatus url={c.URL} jobs={jobs} />
                        </div>
                      ))}
                </td>
                <td className="mono">
                  {b.ImplantConfig?.IsBeacon ? `${t('implants.beaconShort')} ` : ''}
                  {b.ImplantConfig?.Interval}s / {b.ImplantConfig?.Jitter}%
                </td>
                <td>{b.ImplantConfig?.Obfuscate ? t('common.yes') : t('common.no')}</td>
                <td>
                  <div className="fs-actions">
                    <button type="button" className="btn sm" onClick={() => downloadBuild(b)}>
                      {t('implants.download')}
                    </button>
                    <button
                      type="button"
                      className="btn sm"
                      title={t('implants.downloadGzHint')}
                      onClick={() => void downloadBuild(b, true)}
                    >
                      {t('implants.downloadGz')}
                    </button>
                    <button type="button" className="btn sm" onClick={() => regenerateBuild(b)}>
                      {t('implants.regenerate')}
                    </button>
                    {(() => {
                      const fmt = (b.ImplantConfig?.Format || '').toUpperCase()
                      const loaderFmt =
                        fmt.includes('SHELLCODE') || fmt.includes('SHARED') || fmt === 'SHARED_LIB'
                      return loaderFmt ? (
                        <Link
                          className="btn sm"
                          to={`/loaders?build=${encodeURIComponent(b.Name)}`}
                        >
                          {t('implants.sendToLoaders')}
                        </Link>
                      ) : null
                    })()}
                    <button type="button" className="btn sm danger" onClick={() => setDeleting({ kind: 'build', name: b.Name })}>
                      {t('profiles.delete')}
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="form-hint" style={{ marginTop: 8 }}>
          {t('implants.sizeHint')}
        </div>
      </div>

      <div className="card">
        <div className="card-title">{t('implants.genTitle')}</div>
        <div className="form-hint" style={{ marginBottom: 10 }}>
          {t('implants.opsecHint')}
        </div>
        <div className="form-grid">
          <div className="field">
            <label>{t('implants.name')}</label>
            <input value={name} onChange={(e) => setName(e.target.value)} placeholder="OneDriveUpdater" />
          </div>
          <div className="field">
            <label>{t('implants.os')}</label>
            <select
              value={os}
              onChange={(e) => {
                const next = e.target.value
                const prevDefault = defaultFormat()
                setOs(next)
                setArch(OS_ARCHES.find((o) => o.os === next)?.arches[0] || 'amd64')
                const formats = FORMATS[next] || ['exe']
                const nextDefault = defaultFormat()
                let f = format
                if (!formats.includes(f) || f === prevDefault) f = nextDefault
                if (!formats.includes(f)) f = formats[0]
                setFormat(f)
              }}
            >
              {OS_ARCHES.map((o) => (
                <option key={o.os} value={o.os}>
                  {o.os}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label>{t('implants.arch')}</label>
            <select value={arch} onChange={(e) => setArch(e.target.value)}>
              {currentOS?.arches.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label>{t('implants.format')}</label>
            <select value={format} onChange={(e) => setFormat(e.target.value)}>
              {formatOptions.map((f) => (
                <option key={f} value={f}>
                  {formatLabel(f)}
                </option>
              ))}
            </select>
            {os === 'windows' && format === 'exe' && (
              <p className="muted">{t('implants.formatWrapHintExe')}</p>
            )}
            {os === 'windows' && format === 'shellcode' && (
              <p className="muted">{t('implants.formatWrapHintShellcode')}</p>
            )}
            {os === 'windows' && format === 'shared' && (
              <p className="muted">{t('implants.formatWrapHintShared')}</p>
            )}
          </div>
          <div className="field">
            <label>{t('implants.c2Listener')}</label>
            <select
              value={listenerId || 'manual'}
              onChange={(e) => {
                const v = e.target.value
                if (v === 'manual') {
                  setListenerId('manual')
                  return
                }
                const job = jobs.find((j) => String(j.ID) === v)
                setListenerId(v)
                if (!job) return
                setC2Type(c2TypeFromJob(job))
                setC2Port(String(job.Port))
                if (hostAuto) {
                  const h = suggestC2Host({ job, sessions, callbackHosts })
                  if (h) setC2Host(h)
                }
              }}
            >
              <option value="manual">{t('implants.c2ListenerManual')}</option>
              {jobs.map((j) => (
                <option key={j.ID} value={String(j.ID)}>
                  {formatListenerOption(j)}
                </option>
              ))}
            </select>
            {!jobs.length && <p className="muted">{t('implants.c2ListenerEmpty')}</p>}
          </div>
          <div className="field">
            <label>{t('implants.c2Type')}</label>
            <select
              value={c2Type}
              disabled={listenerId !== '' && listenerId !== 'manual'}
              onChange={(e) => {
                const next = e.target.value
                setC2Type(next)
                setListenerId('manual')
                const typeName = listenerJobName(next)
                const match = jobs.find((j) => j.Name.toLowerCase() === typeName)
                setC2Port(match ? String(match.Port) : defaultC2Port(next) || c2Port)
              }}
            >
              {C2_TYPES.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label>{t('implants.c2Host')}</label>
            <input
              value={c2Host}
              placeholder={suggestedHost || t('implants.c2HostPlaceholder')}
              onChange={(e) => {
                setHostAuto(false)
                setC2Host(e.target.value)
              }}
            />
            <label className="check" style={{ marginTop: 6, display: 'flex', gap: 6, alignItems: 'center' }}>
              <input
                type="checkbox"
                checked={hostAuto}
                onChange={(e) => {
                  setHostAuto(e.target.checked)
                  if (e.target.checked && suggestedHost) setC2Host(suggestedHost)
                }}
              />
              {t('implants.c2HostAuto')}
            </label>
            {hostAuto && suggestedHost && (
              <p className="muted">{t('implants.c2HostAutoHint', { host: suggestedHost })}</p>
            )}
          </div>
          <div className="field">
            <label>{t('implants.c2Port')}</label>
            <input
              value={c2Port}
              onChange={(e) => {
                setListenerId('manual')
                setC2Port(e.target.value)
              }}
            />
          </div>
          <div className="field check">
            <label>
              <input type="checkbox" checked={isBeacon} onChange={(e) => setIsBeacon(e.target.checked)} />
              {t('implants.isBeacon')}
            </label>
          </div>
          <div className="field">
            <label>{isBeacon ? t('implants.beaconInterval') : t('implants.interval')}</label>
            <input type="number" value={reconInterval} onChange={(e) => setReconInterval(e.target.value)} />
          </div>
          <div className="field">
            <label>{t('implants.jitter')}</label>
            <input type="number" value={jitter} onChange={(e) => setJitter(e.target.value)} />
          </div>
          <div className="field">
            <label>{t('implants.maxErrors')}</label>
            <input type="number" value={maxErrors} onChange={(e) => setMaxErrors(e.target.value)} />
          </div>
          <div className="form-hint span-all">{t('implants.maxErrorsHint')}</div>
          {isBeacon && (
            <div className="form-hint span-all">{t('implants.beaconHint')}</div>
          )}
          <div className="field check">
            <label>
              <input type="checkbox" checked={obfuscate} onChange={(e) => setObfuscate(e.target.checked)} />
              {t('implants.obfuscate')}
            </label>
          </div>
          <div className="field check">
            <label>
              <input
                type="checkbox"
                checked={polymorph}
                onChange={(e) => {
                  setPolymorph(e.target.checked)
                  if (e.target.checked) setObfuscate(true)
                }}
              />
              {t('implants.polymorph')}
            </label>
          </div>
          {obfuscate && <p className="muted span-all">{t('implants.obfuscateHint')}</p>}
          {polymorph && <p className="muted span-all">{t('implants.polymorphHint')}</p>}
          <div className="field check">
            <label>
              <input type="checkbox" checked={debug} onChange={(e) => setDebug(e.target.checked)} />
              {t('implants.debug')}
            </label>
          </div>
          <div className="field check">
            <label>
              <input type="checkbox" checked={evasion} onChange={(e) => setEvasion(e.target.checked)} />
              {t('implants.evasion')}
            </label>
          </div>
          {format === 'shellcode' && (
            <>
              <div className="field check">
                <label>
                  <input type="checkbox" checked={sgnEnabled} onChange={(e) => setSgnEnabled(e.target.checked)} />
                  {t('implants.sgnEnabled')}
                </label>
              </div>
              <div className="field">
                <label>{t('implants.shellcodeEntropy')}</label>
                <select
                  value={shellcodeEntropy}
                  onChange={(e) => setShellcodeEntropy(Number(e.target.value))}
                >
                  <option value={1}>{t('implants.entropyNone')}</option>
                  <option value={2}>{t('implants.entropyNames')}</option>
                  <option value={3}>{t('implants.entropyEncrypt')}</option>
                </select>
              </div>
              {os === 'windows' && (
                <>
                  <div className="field">
                    <label>{t('implants.donutBypass')}</label>
                    <select
                      value={shellcodeBypass}
                      onChange={(e) => setShellcodeBypass(Number(e.target.value))}
                    >
                      <option value={1}>{t('implants.bypassNone')}</option>
                      <option value={2}>{t('implants.bypassAbort')}</option>
                      <option value={3}>{t('implants.bypassContinue')}</option>
                    </select>
                    <p className="muted">{t('implants.donutBypassHint')}</p>
                  </div>
                  <div className="field">
                    <label>{t('implants.donutExitOpt')}</label>
                    <select
                      value={shellcodeExitOpt}
                      onChange={(e) => setShellcodeExitOpt(Number(e.target.value))}
                    >
                      <option value={1}>{t('implants.exitThread')}</option>
                      <option value={2}>{t('implants.exitProcess')}</option>
                      <option value={3}>{t('implants.exitBlock')}</option>
                    </select>
                    <p className="muted">{t('implants.donutExitHint')}</p>
                  </div>
                </>
              )}
            </>
          )}
          {(c2Type === 'http' || c2Type === 'https') && (
            <div className="field">
              <label>{t('implants.httpC2Profile')}</label>
              <select value={httpC2Profile} onChange={(e) => setHttpC2Profile(e.target.value)}>
                <option value="">{t('implants.httpC2AutoBlend')}</option>
                {httpC2Profiles.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
              {httpC2Blocked ? (
                <p className="warn-hint">{t('implants.httpC2DefaultBlocked')}</p>
              ) : (
                <p className="muted">{t('implants.httpC2Hint')}</p>
              )}
            </div>
          )}
          {(c2Type === 'http' || c2Type === 'https') && (
            <div className="field span-all">
              <div className="card-title" style={{ marginTop: 4 }}>
                {t('implants.httpC2BlendTitle')}
              </div>
              <div className="form-hint" style={{ marginBottom: 6 }}>
                {t('implants.httpC2BlendHint')}
              </div>
              <div className="form-grid">
                <div className="field">
                  <label>{t('implants.httpC2BlendPreset')}</label>
                  <select value={blendPreset} onChange={(e) => setBlendPreset(e.target.value)}>
                    {(blendPresets.length ? blendPresets : ['updater'])?.map((p) => (
                      <option key={p} value={p}>
                        {p}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label>{t('implants.httpC2BlendSeed')}</label>
                  <input value={blendSeed} onChange={(e) => setBlendSeed(e.target.value)} />
                </div>
                <div className="field span-all form-actions">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void blendProfile()}
                    disabled={blendBusy}
                  >
                    {t('implants.httpC2BlendGenerate')}
                  </button>
                  <button
                    type="button"
                    className="btn primary"
                    onClick={() => void saveBlendedProfile()}
                    disabled={!blended || blendSaving}
                  >
                    {t('implants.httpC2BlendSave')}
                  </button>
                </div>
              </div>
              {blended && (
                <div className="form-hint" style={{ marginTop: 6 }}>
                  <div>
                    {t('implants.httpC2BlendSummary', {
                      name: blended.name,
                      nonce: blended.nonce,
                      ua: blended.ua,
                      paths: blended.paths,
                      ext: blended.ext,
                    })}
                  </div>
                  {blendWarnings.length > 0 ? (
                    <ul style={{ margin: '4px 0 0 16px' }}>
                      {blendWarnings.map((wr) => (
                        <li key={wr} className="warn-hint">
                          {wr}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div>{t('implants.httpC2BlendClean')}</div>
                  )}
                </div>
              )}
            </div>
          )}
          <div className="field check">
            <label>
              <input
                type="checkbox"
                checked={trafficEncodersEnabled}
                onChange={(e) => setTrafficEncodersEnabled(e.target.checked)}
              />
              {t('implants.trafficEncoders')}
            </label>
          </div>
          {trafficEncodersEnabled && trafficEncoders.length > 0 && (
            <div className="field">
              <label>{t('implants.trafficEncoderList')}</label>
              <select
                multiple
                value={selectedEncoders}
                onChange={(e) =>
                  setSelectedEncoders(Array.from(e.target.selectedOptions).map((o) => o.value))
                }
                style={{ minHeight: 72 }}
              >
                {trafficEncoders.map((enc) => (
                  <option key={enc} value={enc}>
                    {enc}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="field check">
            <label>
              <input
                type="checkbox"
                checked={limitDomainJoined}
                onChange={(e) => setLimitDomainJoined(e.target.checked)}
              />
              {t('implants.limitDomainJoined')}
            </label>
          </div>
          <div className="field">
            <label>{t('implants.limitHostname')}</label>
            <input
              value={limitHostname}
              onChange={(e) => setLimitHostname(e.target.value)}
              placeholder="DESKTOP-*"
            />
          </div>
          <div className="field">
            <label>{t('implants.limitUsername')}</label>
            <input value={limitUsername} onChange={(e) => setLimitUsername(e.target.value)} />
          </div>
          <div className="field">
            <label>{t('implants.limitDatetime')}</label>
            <input
              type="text"
              value={limitDatetime}
              onChange={(e) => setLimitDatetime(e.target.value)}
              placeholder="2025-12-31T23:59:59Z"
            />
          </div>
          <div className="form-hint span-all">{t('implants.limitDatetimeHint')}</div>
          <div className="field">
            <label>{t('implants.limitFileExists')}</label>
            <input
              value={limitFileExists}
              onChange={(e) => setLimitFileExists(e.target.value)}
              placeholder="C:\Windows\System32\notepad.exe"
            />
          </div>
          <div className="field">
            <label>{t('implants.limitLocale')}</label>
            <input
              value={limitLocale}
              onChange={(e) => setLimitLocale(e.target.value)}
              placeholder="en-US"
            />
          </div>
          <div className="field">
            <label>{t('implants.externalBuilder')}</label>
            <select value={externalBuilderName} onChange={(e) => setExternalBuilderName(e.target.value)}>
              <option value="">{t('implants.externalBuilderNone')}</option>
              {extBuilders.map((b) => (
                <option key={`${b.name}-${b.operator_name}`} value={b.name}>
                  {t('implants.extBuilderLine', {
                    name: b.name || 'builder',
                    operator: b.operator_name || '—',
                    target: `${b.goos}/${b.goarch}`,
                  })}
                </option>
              ))}
            </select>
          </div>
          <div className="form-hint span-all">{t('implants.externalBuilderHint')}</div>
          <div className="field span-all">
            <label>{t('implants.canaryDomains')}</label>
            <input
              value={canaryDomains}
              onChange={(e) => setCanaryDomains(e.target.value)}
              placeholder="cdn.example.com, updates.example.net"
            />
          </div>
          <div className="form-hint span-all">{t('implants.canaryHint')}</div>
          <div className="field check">
            <label>
              <input
                type="checkbox"
                checked={replaceExisting}
                onChange={(e) => setReplaceExisting(e.target.checked)}
              />
              {t('implants.replaceExisting')}
            </label>
          </div>
          <div className="field span-all form-actions">
            <button
              type="button"
              className="btn primary"
              onClick={generate}
              disabled={generating || httpC2Blocked || !c2Host.trim()}
            >
              {generating ? t('implants.generating') : t('implants.generate')}
            </button>
            <button
              type="button"
              className="btn"
              title={t('implants.stealthHint')}
              onClick={() => {
                const preset = stealthPreset()
                setObfuscate(preset.obfuscate)
                setPolymorph(preset.polymorph)
                setDebug(preset.debug)
                setReconInterval(preset.interval)
                setJitter(preset.jitter)
              }}
            >
              {t('implants.stealthPreset')}
            </button>
          </div>
        </div>
        {nameAlreadyUsed && !replaceExisting && (
          <div className="form-hint warn-hint">
            {t('implants.nameTakenHint', { name })}
          </div>
        )}
        {format === 'service' && (
          <div className="form-hint" style={{ marginTop: 10 }}>
            <strong>{t('implants.serviceHintTitle')}</strong> {t('implants.serviceHintBody')}
            <div className="form-grid" style={{ marginTop: 8 }}>
              <div className="field">
                <label>{t('implants.serviceName')}</label>
                <input value={serviceNameHint} onChange={(e) => setServiceNameHint(e.target.value)} />
              </div>
              <div className="field">
                <label>{t('implants.serviceDesc')}</label>
                <input value={serviceDescHint} onChange={(e) => setServiceDescHint(e.target.value)} />
              </div>
            </div>
            <div style={{ marginTop: 6, color: 'var(--text-mute)', fontSize: 'var(--fs-sm)' }}>
              {t('implants.serviceHintNote', { name: serviceNameHint, desc: serviceDescHint })}
            </div>
          </div>
        )}
        {typedC2Missing && (
          <div className="form-hint warn-hint" style={{ marginTop: 8 }}>
            {t('implants.typedC2Missing', { url: typedC2Url, type: c2Type })}
          </div>
        )}
        {!c2Host.trim() && (
          <div className="form-hint warn-hint" style={{ marginTop: 8 }}>
            {t('implants.c2HostRequired')}
          </div>
        )}
        <div className="profile-save">
          <input
            className="profile-name-input"
            type="text"
            placeholder={t('profiles.profileName')}
            value={profileName}
            onChange={(e) => setProfileName(e.target.value)}
          />
          <button type="button" className="btn" onClick={saveProfile} disabled={!profileName}>
            {t('profiles.saveAs')}
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-title">{t('implants.opsecTitle')}</div>
        {opsecReport ? (
          <>
            <div className="form-hint" style={{ marginBottom: 8 }}>
              <span
                className={`badge ${
                  opsecReport.level === 'good' ? 'green' : opsecReport.level === 'fair' ? 'yellow' : 'red'
                }`}
              >
                {opsecReport.score}/100
              </span>{' '}
              {opsecReport.summary}
            </div>
            <ul className="opsec-findings">
              {opsecReport.findings.map((f) => (
                <li key={f.id} className={`opsec-finding opsec-${f.level}`}>
                  <span className="opsec-layer">L{f.layer}</span>
                  <span>{f.message}</span>
                  {f.fix && <span className="muted"> — {f.fix}</span>}
                </li>
              ))}
            </ul>
            <div className="form-hint" style={{ marginTop: 6 }}>
              {t('implants.opsecDisclaimer')}
            </div>
          </>
        ) : (
          <div className="form-hint">{t('implants.opsecLoading')}</div>
        )}
      </div>

      <div className="card">
        <div className="card-title">{t('implants.manifestTitle')}</div>
        <div className="form-hint" style={{ marginBottom: 8 }}>
          {t('implants.manifestHint')}
        </div>
        {manifestBuilds.length === 0 ? (
          <div className="form-hint">{t('implants.manifestEmpty')}</div>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>{t('implants.manifestName')}</th>
                <th>{t('implants.manifestSha')}</th>
                <th>{t('implants.manifestSize')}</th>
                <th>{t('implants.manifestScore')}</th>
                <th>{t('implants.manifestWhen')}</th>
              </tr>
            </thead>
            <tbody>
              {manifestBuilds.map((b, i) => (
                <tr key={`${b.name}-${b.time}-${i}`}>
                  <td>{b.name}</td>
                  <td>
                    <code>{b.sha256 ? b.sha256.slice(0, 12) : '—'}</code>
                  </td>
                  <td>{b.size ? formatBytes(b.size) : '—'}</td>
                  <td>{b.score ? `${b.score} (${b.level})` : '—'}</td>
                  <td className="muted">{b.time.replace('T', ' ').slice(0, 16)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="form-actions" style={{ marginTop: 8 }}>
          <button type="button" className="btn" onClick={refreshManifest}>
            {t('common.refresh')}
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-title">{t('implants.spoofTitle')}</div>
        <div className="form-hint" style={{ marginBottom: 10 }}>
          {t('implants.spoofHint')}
        </div>
        {windowsPeBuilds.length === 0 ? (
          <div className="form-hint">{t('implants.spoofWindowsOnly')}</div>
        ) : (
          <div className="form-grid">
            <div className="field">
              <label>{t('implants.spoofPickBuild')}</label>
              <select
                value={spoofBuildName || windowsPeBuilds[0]?.Name || ''}
                onChange={(e) => setSpoofBuildName(e.target.value)}
              >
                {windowsPeBuilds.map((b) => (
                  <option key={b.Name} value={b.Name}>
                    {b.Name}
                  </option>
                ))}
              </select>
            </div>
            <div className="field span-all">
              <label>{t('implants.spoofSource')}</label>
              <input
                type="file"
                onChange={(e) => void inspectDonorFile(e.target.files?.[0] || null)}
              />
              <div className="form-hint">{t('implants.spoofCopyHint')}</div>
            </div>
            {donorBusy && <div className="form-hint span-all">{t('implants.spoofInspecting')}</div>}
            {donorError && <div className="form-hint span-all bad">{donorError}</div>}
            {donor && (
              <div className="span-all">
                <div className="card-title" style={{ marginTop: 4 }}>
                  {t('implants.spoofDonorTitle')}
                </div>
                <div className="form-hint" style={{ marginBottom: 6 }}>
                  {donor.summary}
                </div>
                <table className="table table-compact">
                  <tbody>
                    <tr>
                      <td>{t('implants.spoofCompany')}</td>
                      <td>{donor.version.company_name || '—'}</td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofDescription')}</td>
                      <td>{donor.version.file_description || '—'}</td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofVersion')}</td>
                      <td>{donor.version.product_version || '—'}</td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofOriginalName')}</td>
                      <td>{donor.version.original_filename || '—'}</td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofManifestLevel')}</td>
                      <td>
                        {donor.manifest.present
                          ? donor.manifest.requested_execution_level || '—'
                          : t('implants.spoofMissing')}
                      </td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofIcons')}</td>
                      <td>{donor.icons}</td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofSigned')}</td>
                      <td>{donor.signed ? t('implants.spoofYes') : t('implants.spoofNo')}</td>
                    </tr>
                    <tr>
                      <td>{t('implants.spoofResources')}</td>
                      <td>{donor.resource_types.length ? donor.resource_types.join(', ') : '—'}</td>
                    </tr>
                  </tbody>
                </table>
                {donor.warnings.length > 0 && (
                  <>
                    <div className="card-title" style={{ marginTop: 8 }}>
                      {t('implants.spoofWarnings')}
                    </div>
                    <ul className="form-hint" style={{ margin: '4px 0 0 16px' }}>
                      {donor.warnings.map((w) => (
                        <li key={w}>{w}</li>
                      ))}
                    </ul>
                  </>
                )}
              </div>
            )}
            <div className="field span-all">
              <div className="card-title" style={{ marginTop: 4 }}>
                {t('implants.spoofPresets')}
              </div>
              <div className="form-hint">{t('implants.spoofPresetHint')}</div>
              <ul className="form-hint" style={{ margin: '4px 0 0 16px' }}>
                {DONOR_PRESETS.map((p) => (
                  <li key={p.path}>
                    <code>{p.path}</code> — {p.why}
                  </li>
                ))}
              </ul>
            </div>
            <div className="field">
              <label>{t('implants.spoofIcon')}</label>
              <input type="file" onChange={(e) => setSpoofIcon(e.target.files?.[0] || null)} />
            </div>
            <div className="field check">
              <label>
                <input
                  type="checkbox"
                  checked={spoofVary}
                  onChange={(e) => setSpoofVary(e.target.checked)}
                />
                {t('implants.spoofVary')}
              </label>
            </div>
            <div className="field span-all form-actions">
              <button
                type="button"
                className="btn primary"
                onClick={spoofApply}
                disabled={spoofing || !spoofSource || !donorCloneable}
              >
                {t('implants.spoofApply')}
              </button>
              {!donorCloneable && (
                <span className="form-hint"> {t('implants.spoofNothingToClone')}</span>
              )}
            </div>
          </div>
        )}
      </div>

      {profiles.length > 0 && (
        <div className="card card-flush">
          <div className="card-title bar">
            {t('profiles.title')}
          </div>
          <table className="data">
            <thead>
              <tr>
                <th>{t('profiles.thName')}</th>
                <th>{t('profiles.thOsArch')}</th>
                <th>{t('profiles.thFormat')}</th>
                <th>{t('profiles.thC2')}</th>
                <th>{t('profiles.thInterval')}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => (
                <tr key={p.Name}>
                  <td className="mono">{p.Name}</td>
                  <td>
                    <span className="badge blue">
                      {p.Config?.OS}/{p.Config?.Arch}
                    </span>
                  </td>
                  <td>{p.Config?.Format || '-'}</td>
                  <td className="mono">{p.Config?.C2?.map((c) => c.URL).join(', ') || '-'}</td>
                  <td className="mono">
                    {p.Config?.IsBeacon ? `${t('implants.beaconShort')} ` : ''}
                    {p.Config?.Interval}s / {p.Config?.Jitter}%
                  </td>
                  <td>
                    <div className="fs-actions">
                      <button type="button" className="btn sm" onClick={() => loadProfile(p)}>
                        {t('profiles.load')}
                      </button>
                      {(() => {
                        const fmt = (p.Config?.Format || '').toUpperCase()
                        const stageFmt = fmt.includes('SHELLCODE') || fmt.includes('SHARED')
                        return stageFmt ? (
                          <Link
                            className="btn sm"
                            to={`/loaders?tab=stage&profile=${encodeURIComponent(p.Name)}`}
                          >
                            {t('implants.sendToLoaders')}
                          </Link>
                        ) : null
                      })()}
                      <button type="button" className="btn sm danger" onClick={() => setDeleting({ kind: 'profile', name: p.Name })}>
                        {t('profiles.delete')}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={!!deleting}
        title={deleting?.kind === 'build' ? t('implants.confirmDelete') : t('profiles.confirmDelete')}
        danger
        busy={busy}
        confirmLabel={t('profiles.delete')}
        onConfirm={() => {
          if (!deleting) return
          if (deleting.kind === 'build') {
            const b = builds.find((x) => x.Name === deleting.name)
            if (b) deleteBuild(b)
          } else {
            const p = profiles.find((x) => x.Name === deleting.name)
            if (p) deleteProfile(p)
          }
        }}
        onCancel={() => setDeleting(null)}
      >
        <p>{deleting ? t('implants.confirmDeleteBody', { name: deleting.name }) : ''}</p>
      </ConfirmDialog>
    </div>
  )
}
