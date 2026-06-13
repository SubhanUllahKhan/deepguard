"use client"

import { useState, useEffect } from "react"
import { useParams, useRouter } from "next/navigation"
import axios from "axios"
import {
    Shield, AlertTriangle, FileText, Activity, Download,
    Share2, Printer, ChevronLeft, Lock, Unlock,
    Search, Code, Layers, Box, Target, ShieldCheck, Zap, ShieldAlert,
    Network, Server, Cpu, Navigation, Eye, Crosshair, CircleDot, ArrowRight, ArrowDown, ActivitySquare, Bot, Sparkles
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { ChatbotPanel } from "@/components/ChatbotPanel"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Badge } from "@/components/ui/badge"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { cn } from "@/lib/utils"
import { PieChart, Pie, Cell, ResponsiveContainer } from "recharts"

export default function ReportPage() {
    const { id } = useParams()
    const router = useRouter()
    const [report, setReport] = useState<any>(null)
    const [loading, setLoading] = useState(true)
    const [error, setError] = useState("")
    const [actionLoading, setActionLoading] = useState(false)
    const [message, setMessage] = useState<{ type: 'success' | 'error', text: string } | null>(null)
    const [downloadToken, setDownloadToken] = useState("")
    const [dynamicStatus, setDynamicStatus] = useState<string | null>(null)
    const [dynamicData, setDynamicData] = useState<any>(null)
    const [isChatOpen, setIsChatOpen] = useState(false)
    const [showDeleteWarning, setShowDeleteWarning] = useState(false)

    const API_URL = "http://127.0.0.1:5000/api"

    useEffect(() => {
        setDownloadToken(localStorage.getItem("token") || "")
    }, [])

    const fetchReport = async () => {
        try {
            const token = localStorage.getItem("token")
            const config = { headers: { Authorization: `Bearer ${token}` } }
            const res = await axios.get(`${API_URL}/results/${id}`, config)
            const reportData = res.data.data || res.data
            setReport(reportData)
            if (reportData.dynamic_status) setDynamicStatus(reportData.dynamic_status)
            if (reportData.dynamic_analysis) setDynamicData(reportData.dynamic_analysis)
            // Auto-show delete warning if file was auto-quarantined and user hasn't seen it yet
            if (reportData.quarantined && !showDeleteWarning) {
                const seenKey = `quarantine_warning_seen_${id}`
                if (!sessionStorage.getItem(seenKey)) {
                    setShowDeleteWarning(true)
                    sessionStorage.setItem(seenKey, 'true')
                }
            }
        } catch (err: any) {
            if (err.response?.status === 401) {
                console.log("Session expired. Redirecting to login...")
                localStorage.removeItem("token")
                localStorage.removeItem("user")
                router.push("/login")
            } else {
                console.error("Report fetch error", err)
                setError(err.response?.data?.error || "Failed to load report")
            }
        } finally {
            setLoading(false)
        }
    }

    useEffect(() => {
        if (!id) return;
        fetchReport()
    }, [id])

    useEffect(() => {
        let interval: NodeJS.Timeout;
        if (id && dynamicStatus === 'pending') {
            interval = setInterval(async () => {
                try {
                    const token = localStorage.getItem("token")
                    const config = { headers: { Authorization: `Bearer ${token}` } }
                    const res = await axios.get(`${API_URL}/analysis/${id}/dynamic_status`, config)
                    
                    if (res.data.status === 'completed') {
                        setDynamicStatus('completed')
                        setDynamicData(res.data.data)
                        clearInterval(interval)
                    } else if (res.data.status === 'failed' || res.data.status === 'error') {
                        setDynamicStatus('failed')
                        clearInterval(interval)
                    }
                } catch (e) {
                    console.error("Polling error", e)
                }
            }, 8000)
        }
        return () => { if (interval) clearInterval(interval) }
    }, [id, dynamicStatus])

    const handleQuarantine = async () => {
        setActionLoading(true)
        setMessage(null)
        try {
            const token = localStorage.getItem("token")
            await axios.post(`${API_URL}/quarantine/${id}`, {}, { headers: { Authorization: `Bearer ${token}` } })
            setMessage({ type: 'success', text: "File has been moved to quarantine on the server." })
            setShowDeleteWarning(true)
            fetchReport() // Refresh status
        } catch (err: any) {
            setMessage({ type: 'error', text: err.response?.data?.error || "Quarantine failed" })
        } finally {
            setActionLoading(false)
        }
    }

    const handleRestore = async () => {
        setActionLoading(true)
        setMessage(null)
        try {
            const token = localStorage.getItem("token")
            await axios.post(`${API_URL}/unquarantine/${id}`, {}, { headers: { Authorization: `Bearer ${token}` } })
            setMessage({ type: 'success', text: "File has been restored." })
            fetchReport() // Refresh status
        } catch (err: any) {
            setMessage({ type: 'error', text: err.response?.data?.error || "Restore failed" })
        } finally {
            setActionLoading(false)
        }
    }

    const handleDownloadHTML = async () => {
        setActionLoading(true)
        try {
            const token = localStorage.getItem("token")
            const response = await axios.get(`${API_URL}/results/${id}/report/html`, {
                headers: { Authorization: `Bearer ${token}` },
                responseType: 'blob'
            })

            // Create download link
            const url = window.URL.createObjectURL(new Blob([response.data]))
            const link = document.createElement('a')
            link.href = url
            // Safe filename
            const safeName = report.filename ? report.filename.replace(/[^a-z0-9]/gi, '_').toLowerCase() : 'analysis';
            link.setAttribute('download', `DeepGuard_Scan_${safeName}.html`)
            document.body.appendChild(link)
            link.click()
            link.remove()
        } catch (err: any) {
            console.error("HTML download failed", err)
            setMessage({ type: 'error', text: "Failed to download HTML report" })
        } finally {
            setActionLoading(false)
        }
    }

    if (loading) return (
        <div className="flex h-screen items-center justify-center bg-background">
            <div className="flex flex-col items-center gap-4">
                <Activity className="h-12 w-12 text-primary animate-pulse" />
                <p className="text-muted-foreground font-mono">ANALYZING ARTIFACT...</p>
            </div>
        </div>
    )

    if (error) return (
        <div className="flex h-screen flex-col items-center justify-center gap-4">
            <AlertTriangle className="h-12 w-12 text-destructive" />
            <p className="text-xl font-semibold">{error}</p>
            <Button onClick={() => router.push("/dashboard")}>Return to Dashboard</Button>
        </div>
    )

    if (!report) return null

    // --- HELPER EXTRACTORS ---
    const analysis = report.full_analysis?.analysis || {}
    const die = analysis.die || report.full_analysis?.packer_info || {}
    const pe = report.analysis?.pe_metadata || report.full_analysis?.analysis?.pe_metadata || report.full_analysis?.pe_metadata || {}
    const yara_matches = report.yara_matches || report.full_analysis?.yara_matches || []
    const capa = report.capa_analysis || report.full_analysis?.capa_analysis || {}
    const risk = report.risk_score

    // Parse IOCs
    let ips = [], domains = []
    try {
        const ioc = typeof report.ioc_analysis === 'string' ? JSON.parse(report.ioc_analysis) : (report.ioc_analysis || {})
        ips = ioc.ips || []
        domains = ioc.domains || []
    } catch (e) { }

    // Parse Strings
    let strings = []
    if (Array.isArray(report.strings)) strings = report.strings
    else if (typeof report.strings === 'object' && report.strings) strings = Object.values(report.strings)

    const isDangerous = risk >= 8.0
    const isSuspicious = risk >= 4.0 && risk < 8.0
    const verdict = isDangerous ? "DANGEROUS" : isSuspicious ? "SUSPICIOUS" : "SAFE"
    const verdictColor = isDangerous ? "text-red-500" : isSuspicious ? "text-orange-500" : "text-green-500"

    // Helper Component for Info Boxes
    const InfoBox = ({ title, children }: { title?: string, children: React.ReactNode }) => (
        <div className="mt-4 p-3 bg-blue-500/5 border border-blue-500/20 rounded-md text-sm text-muted-foreground flex gap-3">
            <div className="text-primary font-bold">i</div>
            <div className="space-y-1">
                {title && <div className="font-semibold text-foreground">{title}</div>}
                <div>{children}</div>
            </div>
        </div>
    )

    return (
        <div className="space-y-6 pb-20 animate-in fade-in duration-500 container mx-auto pt-6">

            {/* --- HEADER --- */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border/40 pb-6">
                <div className="flex items-start gap-4">
                    <Button variant="outline" size="icon" onClick={() => router.back()} className="mt-1">
                        <ChevronLeft className="h-4 w-4" />
                    </Button>
                    <div>
                        <div className="flex items-center gap-3">
                            <h1 className="text-3xl font-bold tracking-tight">{report.filename}</h1>
                            <Badge className={cn(
                                "text-sm font-bold px-3 py-1",
                                isDangerous ? "bg-red-500 text-white" :
                                    isSuspicious ? "bg-orange-500 text-white" :
                                        "bg-green-500 text-white"
                            )}>
                                {verdict}
                            </Badge>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm text-muted-foreground font-mono mt-2">
                            <span>{report.file_hash?.substring(0, 16)}...</span>
                            <span>•</span>
                            <span>{(report.file_size / 1024).toFixed(2)} KB</span>
                            <span>•</span>
                            <span>{new Date(report.created_at).toLocaleDateString()}</span>
                        </div>
                    </div>
                </div>
                <div className="flex flex-col items-end gap-2">
                    <div className="flex gap-2">
                        <Button variant="outline" onClick={handleDownloadHTML} disabled={actionLoading} className="bg-primary hover:bg-primary/90 text-white border-0 hidden sm:flex">
                            <Download className="mr-2 h-4 w-4" /> Download
                        </Button>
                        <Button onClick={() => setIsChatOpen(true)} className="bg-gradient-to-r from-primary to-indigo-500 hover:from-primary/90 hover:to-indigo-500/90 text-white border-0 shadow-lg shadow-indigo-500/20 transition-all hover:scale-105 active:scale-95">
                            <Sparkles className="mr-2 h-4 w-4" /> DeepGuard AI
                        </Button>
                        {!report?.quarantined ? (
                            <Button variant="outline" onClick={handleQuarantine} disabled={actionLoading} className="hidden lg:flex border-red-500/50 text-red-500 hover:bg-red-500/10">
                                <Lock className="mr-2 h-4 w-4" /> Quarantine
                            </Button>
                        ) : (
                            <Button variant="outline" onClick={handleRestore} disabled={actionLoading} className="hidden lg:flex border-green-500/50 text-green-500 hover:bg-green-500/10">
                                <Unlock className="mr-2 h-4 w-4" /> Restore
                            </Button>
                        )}
                    </div>
                    {message && (
                        <div className={cn("text-xs font-bold px-2 py-1 rounded", message.type === 'success' ? "bg-green-100 text-green-700" : "bg-red-100 text-red-700")}>
                            {message.text}
                        </div>
                    )}
                </div>
            </div>

            {/* ===== DELETE ORIGINAL FILE WARNING BANNER ===== */}
            {showDeleteWarning && (
                <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm animate-in fade-in duration-300">
                    <div className="bg-card border border-destructive/50 rounded-2xl shadow-2xl shadow-red-500/10 max-w-lg w-full mx-4 overflow-hidden animate-in zoom-in-95 duration-300">
                        {/* Red header strip */}
                        <div className="bg-gradient-to-r from-red-600 to-orange-600 px-6 py-4 flex items-center gap-3">
                            <div className="bg-white/20 p-2 rounded-full">
                                <AlertTriangle className="h-6 w-6 text-white" />
                            </div>
                            <div>
                                <h3 className="text-lg font-bold text-white">Action Required: Delete Original File</h3>
                                <p className="text-white/80 text-xs">Important security step</p>
                            </div>
                        </div>
                        {/* Body */}
                        <div className="p-6 space-y-4">
                            <p className="text-foreground leading-relaxed">
                                The file <strong className="text-destructive">{report?.filename}</strong> has been successfully quarantined on the server.
                            </p>
                            <div className="bg-red-500/10 border border-red-500/30 rounded-xl p-4 space-y-2">
                                <p className="text-sm font-bold text-red-500 flex items-center gap-2">
                                    <AlertTriangle className="h-4 w-4" /> The original file is still on your computer!
                                </p>
                                <p className="text-sm text-muted-foreground leading-relaxed">
                                    For security reasons, web browsers do not allow websites to delete files from your device. 
                                    You must <strong className="text-foreground">manually delete</strong> the original file from your 
                                    <strong className="text-foreground"> Downloads folder</strong> (or wherever you saved it) to fully protect your system.
                                </p>
                            </div>
                            <div className="bg-muted/50 rounded-lg p-3 text-sm space-y-1">
                                <p className="font-bold text-foreground">How to delete:</p>
                                <ol className="list-decimal list-inside text-muted-foreground space-y-1 pl-1">
                                    <li>Open your <strong>Downloads folder</strong> or the location where you saved the file</li>
                                    <li>Find <strong className="text-destructive">{report?.filename}</strong></li>
                                    <li>Right-click → <strong>Delete</strong> (or press Shift+Delete to permanently remove)</li>
                                    <li>Empty your Recycle Bin for permanent removal</li>
                                </ol>
                            </div>
                        </div>
                        {/* Footer */}
                        <div className="px-6 pb-6 flex justify-end">
                            <Button 
                                onClick={() => setShowDeleteWarning(false)}
                                className="bg-gradient-to-r from-red-600 to-orange-600 hover:from-red-700 hover:to-orange-700 text-white px-8 shadow-lg shadow-red-500/20"
                            >
                                I Understand, Close
                            </Button>
                        </div>
                    </div>
                </div>
            )}

            {/* ===== QUARANTINE STATUS BANNER ===== */}
            {report?.quarantined && (
                <div className="flex items-center gap-3 p-4 bg-orange-500/10 border border-orange-500/30 rounded-xl animate-in slide-in-from-top-2 duration-500">
                    <div className="bg-orange-500/20 p-2 rounded-full shrink-0">
                        <Lock className="h-5 w-5 text-orange-500" />
                    </div>
                    <div className="flex-1">
                        <p className="text-sm font-bold text-orange-500">This file is quarantined</p>
                        <p className="text-xs text-muted-foreground">
                            The file has been moved to an isolated quarantine folder on the server. 
                            <strong className="text-foreground"> Make sure you also delete the original file from your computer.</strong>
                        </p>
                    </div>
                    <Button 
                        variant="outline" 
                        size="sm" 
                        className="shrink-0 border-orange-500/50 text-orange-500 hover:bg-orange-500/10"
                        onClick={() => setShowDeleteWarning(true)}
                    >
                        <AlertTriangle className="mr-2 h-3 w-3" /> How to delete
                    </Button>
                </div>
            )}

            <Tabs defaultValue="overview" className="space-y-6">
                <TabsList className="grid w-full grid-cols-4 h-auto p-1 bg-muted/50 rounded-xl">
                    <TabsTrigger value="overview" className="py-3 rounded-lg font-semibold">Summary Report</TabsTrigger>
                    <TabsTrigger value="details" className="py-3 rounded-lg font-semibold">Technical Details</TabsTrigger>
                    <TabsTrigger value="sandbox" className="py-3 rounded-lg font-semibold relative">
                        Sandbox (Dynamic)
                        {dynamicStatus === 'pending' && <span className="absolute top-2 right-2 h-2 w-2 rounded-full bg-blue-500 animate-pulse shadow-[0_0_8px_rgba(59,130,246,0.8)]"></span>}
                    </TabsTrigger>
                    <TabsTrigger value="advanced" className="py-3 rounded-lg font-semibold text-muted-foreground/70">Raw Data</TabsTrigger>
                </TabsList>

                {/* === OVERVIEW TAB === */}
                <TabsContent value="overview" className="space-y-6">
                    <div className="grid gap-6 md:grid-cols-2">
                        {/* SCORE CARD */}
                        <Card className={cn(
                            "shadow-lg border-0 bg-card border-b-8",
                            isDangerous ? "border-b-red-500" : isSuspicious ? "border-b-orange-500" : "border-b-green-500"
                        )}>
                            <CardHeader>
                                <CardTitle className="flex items-center gap-2 text-xl">
                                    <ShieldCheck className={cn(
                                        "h-6 w-6",
                                        isDangerous ? "text-red-500" : isSuspicious ? "text-orange-500" : "text-green-500"
                                    )} /> 
                                    System Recommendation (Threat Level)
                                </CardTitle>
                            </CardHeader>
                            <CardContent className="flex flex-col items-center justify-center py-6">
                                <div className={cn("text-7xl font-black mb-1 drop-shadow-sm tracking-tighter", verdictColor)}>
                                    {risk}<span className="text-3xl text-muted-foreground/50">/10</span>
                                </div>
                                <div className="text-xl font-bold text-foreground mb-4 uppercase tracking-widest">{verdict}</div>
                                <div className="text-center max-w-sm text-sm text-balance leading-relaxed">
                                    {isDangerous
                                        ? <strong>Critical Danger: Do not open this file under any circumstances. It contains highly malicious code designed to harm your system or steal your data.</strong>
                                        : isSuspicious
                                            ? <strong>Warning: This file exhibits very strange behavior. We strongly advise you NOT to open it unless you are a security expert.</strong>
                                            : "This file appears completely safe to use. Our engines found no signs of malicious activity."
                                    }
                                </div>
                                <InfoBox>
                                    This Threat Level score calculates the likelihood that the software is a virus.
                                    {risk >= 8 ? " A score above 8.0 confirms it is malware." :
                                        risk >= 4 ? " A moderate score means it acts closely like a virus." :
                                            " A low score means it resembles normal software."}
                                </InfoBox>
                            </CardContent>
                        </Card>


                        {/* FILE DETAILS */}
                        <Card className="shadow-lg border border-border/50 bg-card">
                            <CardHeader className="bg-muted/10 border-b pb-4">
                                <CardTitle className="flex items-center gap-2 text-lg">
                                    <FileText className="h-5 w-5 text-indigo-400" /> Basic File Information
                                </CardTitle>
                                <CardDescription>Physical characteristics of the uploaded file.</CardDescription>
                            </CardHeader>
                            <CardContent className="p-6">
                                <div className="space-y-6">
                                    <div>
                                        <div className="flex items-center gap-2 text-xs uppercase font-bold text-muted-foreground mb-1">
                                            <FileText className="w-3 h-3" /> Exact File Name
                                        </div>
                                        <div className="font-mono text-sm break-all font-semibold text-foreground p-2 bg-muted/20 border rounded">{report.filename}</div>
                                    </div>
                                    <div className="grid grid-cols-2 gap-6">
                                        <div>
                                            <div className="flex items-center gap-2 text-xs uppercase font-bold text-muted-foreground mb-1">
                                                <Box className="w-3 h-3" /> Software Type
                                            </div>
                                            <div className="font-mono text-sm p-2 bg-muted/20 border rounded">{die.type || report.filename.split('.').pop()?.toUpperCase() || 'UNKNOWN'}</div>
                                        </div>
                                        <div>
                                            <div className="flex items-center gap-2 text-xs uppercase font-bold text-muted-foreground mb-1">
                                                <Layers className="w-3 h-3" /> Size on Disk
                                            </div>
                                            <div className="font-mono text-sm p-2 bg-muted/20 border rounded">{(report.file_size / 1024).toFixed(2)} KB <span className="text-muted-foreground text-xs ml-1">({report.file_size} b)</span></div>
                                        </div>
                                    </div>
                                    <div>
                                        <div className="flex items-center gap-2 text-xs uppercase font-bold text-muted-foreground mb-1">
                                            <Search className="w-3 h-3" /> Unique File Fingerprint (MD5 Hash)
                                        </div>
                                        <div className="font-mono text-xs break-all text-indigo-300 p-2 bg-indigo-500/10 border border-indigo-500/20 rounded select-all">{report.file_hash}</div>
                                    </div>
                                </div>
                            </CardContent>
                        </Card>

                        {/* EXECUTIVE SUMMARY */}
                        <Card className="shadow-lg border-0 bg-card md:col-span-2">
                            <CardHeader className="bg-muted/30 border-b">
                                <CardTitle className="flex items-center gap-2 text-2xl">
                                    <FileText className="h-6 w-6 text-emerald-500" /> What Does This File Do? (Executive Summary)
                                </CardTitle>
                            </CardHeader>
                            <CardContent className="pt-6">
                                <div className="space-y-6">
                                    <div className={cn(
                                        "p-5 rounded-xl border border-border shadow-sm",
                                        isDangerous ? "bg-red-500/5 border-red-500/20" : isSuspicious ? "bg-orange-500/5 border-orange-500/20" : "bg-green-500/5 border-green-500/20"
                                    )}>
                                        <h4 className="font-bold text-lg mb-3 flex items-center gap-2">
                                            <Activity className={cn("h-5 w-5", isDangerous ? "text-red-500" : isSuspicious ? "text-orange-500" : "text-green-500")} /> 
                                            Our Conclusion
                                        </h4>
                                        <p className="text-base leading-relaxed text-foreground">
                                            We have fully analyzed <strong>{report.filename}</strong> and concluded it is <strong>{isDangerous ? 'Highly Dangerous' : isSuspicious ? 'Suspicious' : 'Safe for Use'}</strong>.
                                            {isDangerous ? (
                                                ` The code directly matches known malware families. It attempts to perform actions that would severely compromise your computer's security, such as bypassing antivirus software or installing backdoors.`
                                            ) : isSuspicious ? (
                                                ` While it doesn't perfectly match a known virus, the software attempts to hide itself or execute strange commands that normal programs shouldn't need.`
                                            ) : (
                                                ` No threats or suspicious footprints were discovered within the code of this program.`
                                            )}
                                            {report.threat_report?.summary?.recommendation && (
                                                <span className="block mt-4 font-bold text-lg border-t border-border pt-4">
                                                    Action Required: <span className={isDangerous ? "text-red-500" : "text-primary"}>{typeof report.threat_report.summary.recommendation === 'string' ? report.threat_report.summary.recommendation : "Protect your device by quarantining this file immediately."}</span>
                                                </span>
                                            )}
                                        </p>
                                    </div>

                                    <div className="grid md:grid-cols-2 gap-6 mt-4">
                                        <div className="border border-border p-5 rounded-xl bg-card">
                                            <div className="flex items-center gap-2 mb-1">
                                                <Target className="h-5 w-5 text-red-500" />
                                                <h4 className="font-bold text-base">Security Red Flags</h4>
                                            </div>
                                            <p className="text-xs text-muted-foreground mb-4">Are there any known virus "fingerprints" directly stamped inside this file?</p>
                                            
                                            <div className="space-y-3">
                                                {yara_matches.length > 0 ? (
                                                    yara_matches.slice(0, 3).map((m: any, i: number) => (
                                                        <div key={i} className="flex items-center gap-3 p-3 rounded-lg bg-red-500/10 text-red-500 border border-red-500/20 shadow-sm transition-transform hover:scale-[1.01]">
                                                            <div className="bg-red-500/20 p-2 rounded-full shrink-0">
                                                                <ShieldAlert className="h-4 w-4" />
                                                            </div>
                                                            <span className="font-mono text-sm font-semibold truncate" title={m.rule}>{m.rule.replace(/_/g, " ")}</span>
                                                        </div>
                                                    ))
                                                ) : (
                                                    <div className="text-sm text-foreground bg-green-500/10 border border-green-500/20 p-4 rounded-lg flex items-center gap-3">
                                                        <ShieldCheck className="h-5 w-5 text-green-500" /> No fingerprints found.
                                                    </div>
                                                )}
                                            </div>
                                        </div>

                                        <div className="border border-border p-5 rounded-xl bg-card">
                                            <div className="flex items-center gap-2 mb-1">
                                                <Zap className="h-5 w-5 text-orange-500" />
                                                <h4 className="font-bold text-base">Suspicious Capabilities</h4>
                                            </div>
                                            <p className="text-xs text-muted-foreground mb-4">What bad things does this code secretly know how to do?</p>
                                            
                                            <div className="space-y-3">
                                                {capa.capabilities && capa.capabilities.length > 0 ? (
                                                    capa.capabilities.slice(0, 3).map((c: any, i: number) => (
                                                        <div key={i} className="flex items-center gap-3 p-3 rounded-lg bg-orange-500/10 text-orange-500 border border-orange-500/20 shadow-sm transition-transform hover:scale-[1.01]">
                                                            <div className="bg-orange-500/20 p-2 rounded-full shrink-0">
                                                                <Activity className="h-4 w-4" />
                                                            </div>
                                                            <span className="text-sm font-semibold truncate capitalize" title={typeof c === 'string' ? c : c.name}>{(typeof c === 'string' ? c : c.name).replace(/-/g, " ")}</span>
                                                        </div>
                                                    ))
                                                ) : (
                                                    <div className="text-sm text-foreground bg-green-500/10 border border-green-500/20 p-4 rounded-lg flex items-center gap-3">
                                                        <ShieldCheck className="h-5 w-5 text-green-500" /> No strange capabilities found.
                                                    </div>
                                                )}
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </CardContent>
                        </Card>
                    </div>
                </TabsContent>

                {/* === TECHNICAL DETAILS TAB === */}
                <TabsContent value="details" className="space-y-6">
                    <div className="grid md:grid-cols-2 gap-6">

                        {/* CAPABILITIES */}
                        <Card className="shadow-sm border border-border">
                            <CardHeader className="bg-muted/10 border-b pb-4">
                                <CardTitle className="flex items-center gap-2 text-lg">
                                    <Code className="h-5 w-5 text-purple-500" /> What is This File Capable of?
                                </CardTitle>
                                <CardDescription>Detected program capabilities and behaviors</CardDescription>
                            </CardHeader>
                            <CardContent className="pt-6">
                                <InfoBox title="Code Analysis Check (CAPA)">
                                    Our engine reverse-engineered this program to see what it is programmed to do (e.g., Delete Files, Record Keystrokes).
                                </InfoBox>
                                <div className="flex flex-wrap gap-2 mt-6">
                                    {capa.capabilities && capa.capabilities.length > 0 ? capa.capabilities.map((c: any, i: number) => (
                                        <Badge key={i} variant="secondary" className="font-mono text-xs bg-purple-500/10 text-purple-400 border border-purple-500/30 hover:bg-purple-500/20 py-1.5 px-3 uppercase tracking-wider">
                                            {typeof c === 'string' ? c.replace(/-/g, " ") : c.name.replace(/-/g, " ")}
                                        </Badge>
                                    )) : <div className="w-full text-center p-6 text-sm text-muted-foreground italic border border-dashed rounded-lg">No specific malicious capabilities mapped.</div>}
                                </div>
                            </CardContent>
                        </Card>

                        {/* YARA */}
                        <Card className="shadow-sm border border-border border-t-4 border-t-red-500">
                            <CardHeader className="bg-muted/10 border-b pb-4">
                                <CardTitle className="flex items-center gap-2 text-lg">
                                    <Target className="h-5 w-5 text-red-500" /> Known Malware Footprints
                                </CardTitle>
                                <CardDescription>Direct matches to known virus families.</CardDescription>
                            </CardHeader>
                            <CardContent className="pt-6">
                                <InfoBox title="YARA Signatures">
                                    Just like police check for fingerprints at a crime scene, we check this file for exact code matches belonging to known hackers and ransomware groups.
                                </InfoBox>
                                <div className="flex flex-col gap-3 mt-6">
                                    {yara_matches.length > 0 ? yara_matches.map((m: any, i: number) => (
                                        <div key={i} className="flex items-center justify-between p-3 border border-red-500/30 bg-red-500/5 rounded-lg">
                                            <span className="font-mono text-sm font-bold text-red-500">{m.rule}</span>
                                            <Badge variant="destructive" className="uppercase text-[10px]">Critical Match</Badge>
                                        </div>
                                    )) : <div className="w-full flex items-center justify-center gap-2 p-6 text-sm text-green-500 border border-green-500/30 bg-green-500/5 rounded-lg"><ShieldCheck className="h-5 w-5" /> No known footprints matched.</div>}
                                </div>
                            </CardContent>
                        </Card>
                    </div>

                    {/* NETWORK ACTIVITY */}
                    <Card className="shadow-sm border border-border">
                        <CardHeader className="bg-muted/10 border-b pb-4">
                            <CardTitle className="flex items-center gap-2 text-lg">
                                <Share2 className="h-5 w-5 text-blue-500" /> Suspicious Servers Connected (Network IOCs)
                            </CardTitle>
                            <CardDescription>Hardcoded internet servers this file is programmed to talk to.</CardDescription>
                        </CardHeader>
                        <CardContent className="pt-6">
                            <div className="grid md:grid-cols-2 gap-6">
                                <div>
                                    <h4 className="flex items-center gap-2 text-sm font-bold text-muted-foreground uppercase mb-4 border-b border-border/50 pb-2">
                                        <Navigation className="h-4 w-4" /> Domains Intercepted
                                    </h4>
                                    {domains.length > 0 ? (
                                        <div className="font-mono text-sm space-y-2">
                                            {domains.map((d: any, i: number) => (
                                                <div key={i} className="flex items-center gap-2 p-2 bg-muted/20 border rounded-md">
                                                    <div className="h-2 w-2 rounded-full bg-blue-500"></div>
                                                    {typeof d === 'string' ? d : d.domain}
                                                </div>
                                            ))}
                                        </div>
                                    ) : <div className="p-4 text-center text-sm text-muted-foreground italic border border-dashed rounded-lg">No web domains hardcoded in this file.</div>}
                                </div>
                                <div>
                                    <h4 className="flex items-center gap-2 text-sm font-bold text-muted-foreground uppercase mb-4 border-b border-border/50 pb-2">
                                        <Server className="h-4 w-4" /> IP Addresses Contacted
                                    </h4>
                                    {ips.length > 0 ? (
                                        <div className="font-mono text-sm space-y-2">
                                            {ips.map((ip: any, i: number) => (
                                                <div key={i} className="flex items-center gap-2 p-2 bg-muted/20 border rounded-md">
                                                    <div className="h-2 w-2 rounded-full bg-blue-500"></div>
                                                    {typeof ip === 'string' ? ip : ip.ip}
                                                </div>
                                            ))}
                                        </div>
                                    ) : <div className="p-4 text-center text-sm text-muted-foreground italic border border-dashed rounded-lg">No bare IP addresses found.</div>}
                                </div>
                            </div>
                        </CardContent>
                    </Card>

                    {/* FILE STRUCTURE */}
                    <Card className="shadow-sm border border-border">
                        <CardHeader className="bg-muted/10 border-b pb-4">
                            <CardTitle className="flex items-center gap-2 text-lg">
                                <Box className="h-5 w-5 text-emerald-500" /> Is The Code Hiding Itself? (Entropy Check)
                            </CardTitle>
                            <CardDescription>A structural breakdown confirming if the virus packed or scrambled its own code.</CardDescription>
                        </CardHeader>
                        <CardContent className="pt-6">
                            <div className="p-5 bg-muted/20 border shadow-sm rounded-xl md:col-span-2">
                                <InfoBox title="What is Code Entropy?">
                                    Entropy measures the "randomness" or messiness of the software code on a scale of 0 to 8. Normal software sits around 4 to 6. If a section hits a 7 or above, it is mathematically proven to be packed or encrypted—a trick standard malware uses so that Antivirus engines cannot read its logic until it's too late.
                                </InfoBox>

                                {pe.sections && pe.sections.length > 0 ? (
                                    <div className="border border-border/50 rounded-lg overflow-hidden mt-6 shadow-sm">
                                        <Table>
                                            <TableHeader>
                                                <TableRow className="bg-muted/50">
                                                    <TableHead className="h-10 text-xs font-bold text-foreground">SECTION NAME</TableHead>
                                                    <TableHead className="h-10 text-xs font-bold text-right text-foreground">RANDOMNESS (ENTROPY)</TableHead>
                                                    <TableHead className="h-10 text-xs font-bold text-right text-foreground">SIZE</TableHead>
                                                    <TableHead className="h-10 text-xs font-bold text-right text-foreground">CONCLUSION</TableHead>
                                                </TableRow>
                                            </TableHeader>
                                            <TableBody>
                                                {pe.sections.map((sec: any, idx: number) => {
                                                    const isHigh = sec.entropy > 7.0;
                                                    return (
                                                        <TableRow key={idx} className="h-12 border-border/40 hover:bg-muted/30">
                                                            <TableCell className="font-mono text-sm font-bold pl-4">
                                                                <div className="bg-muted/50 inline-block px-2 py-1 rounded">{sec.name}</div>
                                                            </TableCell>
                                                            <TableCell className={cn("text-sm text-right font-mono", isHigh ? "text-red-500 font-extrabold text-base" : "")}>
                                                                {isHigh && <AlertTriangle className="inline w-3 h-3 mr-1 text-red-500 mb-0.5" />}
                                                                {sec.entropy?.toFixed(3)}/8
                                                            </TableCell>
                                                            <TableCell className="text-sm text-right font-mono text-muted-foreground">{sec.virtual_size}</TableCell>
                                                            <TableCell className="text-right pr-4">
                                                                {isHigh ? (
                                                                    <Badge variant="destructive" className="font-bold uppercase tracking-widest text-[10px] py-1 border-red-500 shadow-sm shadow-red-500/20">Packed/Hidden</Badge>
                                                                ) : (
                                                                    <Badge variant="outline" className="text-[10px] py-1 text-muted-foreground font-semibold uppercase tracking-widest bg-muted/10">Normal Code</Badge>
                                                                )}
                                                            </TableCell>
                                                        </TableRow>
                                                    )
                                                })}
                                            </TableBody>
                                        </Table>
                                    </div>
                                ) : (
                                    <div className="text-sm text-muted-foreground italic mt-4 p-4 border border-dashed rounded text-center">No structural section data is available for this file type.</div>
                                )}
                            </div>
                        </CardContent>
                    </Card>

                    {/* STRINGS */}
                    <Card className="shadow-sm border border-border">
                        <CardHeader className="bg-muted/10 border-b pb-4">
                            <CardTitle className="flex items-center gap-2 text-lg">
                                <FileText className="h-5 w-5 text-yellow-500" /> Hidden Text Messages (Readable Strings)
                            </CardTitle>
                            <CardDescription>Raw readable English text pulled straight out from the compiled code.</CardDescription>
                        </CardHeader>
                        <CardContent className="pt-6">
                            <InfoBox>
                                Viruses often accidentally leave behind clues in plain text, such as hacker IP addresses, error messages, or internal file paths they plan to attack.
                            </InfoBox>
                            <div className="mt-6 h-64 overflow-y-auto p-5 bg-[#0a0f1c] rounded-xl font-mono text-xs text-yellow-400/80 border border-border shadow-inner relative leading-relaxed">
                                <div className="absolute inset-x-0 top-0 h-4 bg-gradient-to-b from-black/20 to-transparent z-10" />
                                {strings.length > 0 ? strings.slice(0, 50).map((s: string, i: number) => (
                                    <div key={i} className="break-all border-b border-yellow-900/20 pb-1 mb-1 hover:text-yellow-400 transition-colors">
                                        <span className="text-yellow-900/50 mr-3 hidden sm:inline-block w-4 text-right">↳</span>
                                        {s}
                                    </div>
                                )) : <div className="flex h-full items-center justify-center italic text-muted-foreground/50">No readable strings extracted.</div>}
                            </div>
                        </CardContent>
                    </Card>

                </TabsContent>

                {/* === SANDBOX TAB === */}
                <TabsContent value="sandbox" className="space-y-6">
                    {/* Educational Header */}
                    <div className="bg-gradient-to-r from-muted/50 to-muted/10 border border-border rounded-xl p-6 flex flex-col md:flex-row items-center gap-6 shadow-sm">
                        <div className="bg-primary/10 p-4 rounded-full shadow-inner border border-primary/20 shrink-0">
                            <Box className="w-10 h-10 text-primary" />
                        </div>
                        <div>
                            <h3 className="text-xl font-bold text-foreground mb-2 flex items-center gap-2">
                                <Eye className="h-5 w-5 text-blue-500" /> Simulation Chamber
                            </h3>
                            <p className="text-sm text-muted-foreground leading-relaxed">
                                A sandbox is a highly secure, isolated "dummy computer". We double-clicked your file inside this fake computer to watch exactly what it tries to do when it thinks no one is looking. This exposes modern viruses that try to hide their true intentions from basic scanners.
                            </p>
                        </div>
                    </div>

                    {dynamicStatus === 'pending' ? (
                        <Card className="border border-border shadow-lg bg-card text-center p-12 rounded-xl overflow-hidden relative">
                            <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-primary to-transparent animate-pulse" />
                            <CardContent className="flex flex-col items-center justify-center space-y-5">
                                <div className="relative">
                                    <div className="absolute inset-0 bg-primary/20 rounded-full animate-ping" />
                                    <div className="relative bg-card rounded-full p-4 border border-primary/30 shadow-[0_0_15px_rgba(var(--primary),0.3)]">
                                        <Activity className="h-10 w-10 text-primary animate-pulse" />
                                    </div>
                                </div>
                                <div>
                                    <h3 className="text-xl font-bold mb-2">Executing File Securely...</h3>
                                    <p className="text-muted-foreground max-w-md mx-auto text-sm">
                                        The sandbox is currently observing the software's behavior in real-time. This includes monitoring process creations, injected code, and secret network connections. (Takes 2-5 minutes)
                                    </p>
                                </div>
                            </CardContent>
                        </Card>
                    ) : dynamicStatus === 'failed' ? (
                        <Card className="border border-red-500/20 shadow-lg bg-red-500/5 text-center p-12 mt-6 rounded-xl">
                           <CardContent className="flex flex-col items-center justify-center space-y-4">
                                <div className="bg-red-500/10 p-4 rounded-full">
                                    <AlertTriangle className="h-10 w-10 text-red-500" />
                                </div>
                                <h3 className="text-xl font-bold text-red-500">Sandbox Execution Failed</h3>
                                <p className="text-muted-foreground max-w-md mx-auto text-sm">
                                    The simulated environment was unable to process this file. It may be corrupted, incompatible with the sandbox architecture, or possessing advanced anti-sandboxing evasion mechanics.
                                </p>
                           </CardContent>
                        </Card>
                    ) : !dynamicData ? (
                        <Card className="border border-border shadow-sm bg-muted/20 text-center p-12 mt-6 rounded-xl">
                           <CardContent className="flex flex-col items-center justify-center space-y-4">
                                <Shield className="h-12 w-12 text-muted-foreground/30" />
                                <h3 className="text-xl font-bold text-foreground">Awaiting Execution</h3>
                                <p className="text-muted-foreground text-sm">Dynamic analysis was not requested or is currently unavailable for this specific file.</p>
                           </CardContent>
                        </Card>
                    ) : (
                        <div className="grid gap-6">
                            {/* Animated Radial Risk Gauge */}
                            <Card className={cn(
                                "shadow-lg border-l-4 rounded-xl overflow-hidden relative",
                                (dynamicData?.info?.score || 0) >= 7 ? "border-l-red-500" : 
                                (dynamicData?.info?.score || 0) >= 4 ? "border-l-orange-500" : 
                                "border-l-green-500"
                            )}>
                                <div className={cn(
                                    "absolute top-0 right-0 w-64 h-64 rounded-full blur-3xl -mr-20 -mt-20 opacity-20",
                                    (dynamicData?.info?.score || 0) >= 7 ? "bg-red-500" : 
                                    (dynamicData?.info?.score || 0) >= 4 ? "bg-orange-500" : "bg-green-500"
                                )}></div>
                                <CardContent className="p-8 flex flex-col md:flex-row items-center gap-12">
                                    <div className="relative w-56 h-56 shrink-0">
                                        <ResponsiveContainer width="100%" height="100%">
                                            <PieChart>
                                                <Pie
                                                    data={[
                                                        { value: Math.min(dynamicData?.info?.score || 0, 10) },
                                                        { value: Math.max(0, 10 - (dynamicData?.info?.score || 0)) }
                                                    ]}
                                                    cx="50%" cy="50%" innerRadius={80} outerRadius={100}
                                                    startAngle={180} endAngle={0}
                                                    dataKey="value" stroke="none"
                                                    cornerRadius={5}
                                                >
                                                    <Cell fill={(dynamicData?.info?.score || 0) >= 7 ? '#ef4444' : (dynamicData?.info?.score || 0) >= 4 ? '#f97316' : '#22c55e'} className="animate-in fade-in zoom-in duration-1000" />
                                                    <Cell fill="#1e293b" />
                                                </Pie>
                                            </PieChart>
                                        </ResponsiveContainer>
                                        <div className="absolute inset-0 flex flex-col items-center justify-center -mt-10">
                                            <span className="text-5xl font-black drop-shadow-md tracking-tighter">{dynamicData?.info?.score || 0}</span>
                                            <span className="text-xs text-muted-foreground uppercase font-bold tracking-widest mt-1">out of 10</span>
                                        </div>
                                    </div>
                                    <div>
                                        <h3 className="text-3xl font-black mb-3 text-foreground tracking-tight drop-shadow-sm flex items-center gap-3">
                                            <Target className={cn(
                                                "h-8 w-8",
                                                (dynamicData?.info?.score || 0) >= 7 ? "text-red-500" : 
                                                (dynamicData?.info?.score || 0) >= 4 ? "text-orange-500" : 
                                                "text-green-500"
                                            )} /> 
                                            Simulation Danger Meter
                                        </h3>
                                        <Badge variant="outline" className={cn(
                                            "text-sm px-4 py-1.5 font-bold border-2 mb-4 drop-shadow-sm",
                                            (dynamicData?.info?.score || 0) >= 7 ? "border-red-500 text-red-500 bg-red-500/10 shadow-[0_0_15px_rgba(239,68,68,0.3)]" : 
                                            (dynamicData?.info?.score || 0) >= 4 ? "border-orange-500 text-orange-500 bg-orange-500/10 shadow-[0_0_15px_rgba(249,115,22,0.3)]" : 
                                            "border-green-500 text-green-500 bg-green-500/10 shadow-[0_0_15px_rgba(34,197,94,0.3)]"
                                        )}>
                                            {(dynamicData?.info?.score || 0) >= 7 ? "CRITICAL RISK MATCH" : 
                                             (dynamicData?.info?.score || 0) >= 4 ? "SUSPICIOUS ACTIVITY" : 
                                             "SAFE BEHAVIOR OBSERVED"}
                                        </Badge>
                                        <p className="text-muted-foreground leading-relaxed max-w-lg">This interactive gauge calculates the exact threat severity based on how the file attempted to behave while isolated inside the Sandbox machine. Higher numbers represent aggressive system attacks.</p>
                                    </div>
                                </CardContent>
                            </Card>

                            {/* Signatures Card */}
                            <Card className="shadow-sm border border-border rounded-xl">
                                <CardHeader className="bg-muted/20 border-b pb-4">
                                    <CardTitle className="flex items-center gap-2 text-lg">
                                        <ShieldAlert className="h-5 w-5 text-orange-500" /> 
                                        Red Flags Displayed
                                    </CardTitle>
                                    <CardDescription>
                                        We caught the file performing the following concerning actions while we watched it.
                                    </CardDescription>
                                </CardHeader>
                                <CardContent className="p-8">
                                    <div className="relative border-l-4 border-muted ml-6 pt-4 pb-8 space-y-12">
                                        
                                        {/* Start Node */}
                                        <div className="absolute -left-[14px] top-0 h-6 w-6 rounded-full border-[5px] border-background bg-blue-500 shadow-[0_0_15px_rgba(59,130,246,0.6)]" />
                                        <div className="pl-8 -mt-2">
                                            <h4 className="font-bold text-lg text-foreground tracking-tight drop-shadow-sm">File Launched</h4>
                                            <p className="text-sm text-muted-foreground mt-1">The virtual machine was successfully initialized and the binary was double-clicked.</p>
                                        </div>

                                        {/* Dynamic Signatures Nodes */}
                                        {dynamicData?.signatures?.length > 0 ? dynamicData.signatures.map((sig: any, idx: number) => (
                                            <div key={idx} className="relative pl-8 animate-in slide-in-from-left-8 fade-in duration-700" style={{ animationDelay: `${idx * 200}ms`, animationFillMode: 'both' }}>
                                                <div className={cn(
                                                    "absolute -left-[14px] top-2 h-6 w-6 rounded-full border-[5px] border-background shadow-[0_0_10px_rgba(0,0,0,0.5)]",
                                                    sig.severity > 2 ? "bg-red-500 shadow-[0_0_15px_rgba(239,68,68,0.8)]" : 
                                                    sig.severity > 1 ? "bg-orange-500 shadow-[0_0_15px_rgba(249,115,22,0.8)]" : 
                                                    "bg-blue-400"
                                                )} />
                                                <div className="bg-card/90 border border-border shadow-md rounded-xl p-5 transition-transform hover:-translate-y-1 hover:shadow-xl group backdrop-blur-sm relative overflow-hidden">
                                                    <div className={cn(
                                                        "absolute left-0 top-0 bottom-0 w-1",
                                                        sig.severity > 2 ? "bg-red-500 shadow-[0_0_20px_rgba(239,68,68,0.8)]" : 
                                                        sig.severity > 1 ? "bg-orange-500" : "bg-blue-500"
                                                    )} />
                                                    <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-2 pl-3">
                                                        <h4 className="font-bold text-foreground text-lg group-hover:text-primary transition-colors">{sig.name}</h4>
                                                        <Badge variant={sig.severity > 2 ? "destructive" : sig.severity > 1 ? "secondary" : "outline"} className="text-[10px] uppercase font-bold tracking-widest px-3 py-1 shadow-sm">
                                                            {sig.severity > 2 ? "Severe Threat Hit" : sig.severity > 1 ? "Suspicious Match" : "System Information"}
                                                        </Badge>
                                                    </div>
                                                    <p className="text-base text-muted-foreground leading-relaxed pl-3">{sig.description}</p>
                                                </div>
                                            </div>
                                        )) : (
                                            <div className="relative pl-8 animate-in fade-in duration-500">
                                                 <div className="absolute -left-[14px] top-2 h-6 w-6 rounded-full border-[5px] border-background bg-green-500 shadow-[0_0_15px_rgba(34,197,94,0.6)]" />
                                                 <div className="bg-green-500/5 border border-green-500/20 shadow-sm rounded-xl p-6 relative overflow-hidden">
                                                     <div className="absolute left-0 top-0 bottom-0 w-1 bg-green-500" />
                                                     <h4 className="font-bold text-green-500 text-lg mb-1 flex items-center gap-2"><ShieldCheck className="h-5 w-5" /> Normal Execution</h4>
                                                     <p className="text-muted-foreground">The software ran quietly without making any unusual or dangerous modifications to the simulated environment.</p>
                                                 </div>
                                            </div>
                                        )}

                                        {/* End Node */}
                                        <div className="absolute -left-[14px] bottom-0 h-6 w-6 rounded-full border-[5px] border-background bg-slate-600" />
                                        <div className="pl-8 pt-4">
                                            <h4 className="font-bold text-lg text-foreground">Sandbox Terminated</h4>
                                            <p className="text-sm text-muted-foreground mt-1">Environment shut down and forensic analysis compiled successfully.</p>
                                        </div>
                                    </div>
                                </CardContent>
                            </Card>

                            <div className="grid md:grid-cols-2 gap-6 items-start mt-6">
                                {/* Visual Process Spawning Map */}
                                <Card className="shadow-lg border-0 bg-card rounded-xl overflow-hidden flex flex-col h-full">
                                    <CardHeader className="bg-gradient-to-r from-muted/50 to-transparent border-b pb-4">
                                        <CardTitle className="flex items-center gap-2 text-xl font-black">
                                            <Cpu className="h-6 w-6 text-indigo-500 shadow-[0_0_15px_rgba(99,102,241,0.5)]" /> 
                                            Did It Run Secret Programs? (Process Map)
                                        </CardTitle>
                                        <CardDescription className="text-base">
                                            Malware often launches invisible secondary programs as a trick.
                                        </CardDescription>
                                    </CardHeader>
                                    <CardContent className="p-0 flex-1 relative bg-[#060813]">
                                        <div className="absolute inset-x-0 top-0 h-4 bg-gradient-to-b from-black/40 to-transparent z-10 pointer-events-none" />
                                        <div className="p-8 font-mono text-sm overflow-y-auto max-h-[400px]">
                                            <div className="flex items-center gap-3 mb-6 animate-in slide-in-from-top-4 fade-in">
                                                <div className="p-3 bg-indigo-500/20 rounded-xl border border-indigo-500/30">
                                                    <Box className="h-6 w-6 text-indigo-400" />
                                                </div>
                                                <div>
                                                    <div className="font-bold text-white text-base">{report.filename}</div>
                                                    <div className="text-xs text-indigo-300">Original Uploaded File (PID: 1000)</div>
                                                </div>
                                            </div>
                                            
                                            <div className="border-l-2 border-dashed border-indigo-500/30 ml-[23px] pl-8 space-y-6">
                                                {dynamicData?.behavior?.processes?.length > 0 ? dynamicData.behavior.processes.map((p: any, i: number) => (
                                                    <div key={i} className="relative group animate-in slide-in-from-left-4 fade-in duration-500" style={{ animationDelay: `${i * 100}ms` }}>
                                                        <div className="absolute -left-[33px] top-4 w-6 border-b-2 border-dashed border-indigo-500/30 group-hover:border-indigo-400 transition-colors" />
                                                        <div className="bg-indigo-950/30 border border-indigo-500/20 p-4 rounded-xl shadow-sm hover:shadow-indigo-500/10 transition-all hover:-translate-y-0.5 backdrop-blur-sm">
                                                            <div className="flex items-center justify-between mb-2">
                                                                <div className="flex items-center gap-2 font-bold text-indigo-100 text-base">
                                                                    <ActivitySquare className="h-4 w-4 text-indigo-400" /> {p.name}
                                                                </div>
                                                                <Badge variant="outline" className="text-[10px] bg-black/50 border-indigo-500/30 text-indigo-300 font-mono tracking-widest">PID: {p.pid}</Badge>
                                                            </div>
                                                            <div className="bg-black/40 p-3 rounded-lg border border-indigo-500/10 text-green-400/80 text-xs overflow-x-auto whitespace-nowrap shadow-inner">
                                                                <span className="text-muted-foreground/50 mr-2 select-none">CMD&gt;</span>{p.command_line}
                                                            </div>
                                                        </div>
                                                    </div>
                                                )) : (
                                                    <div className="relative pl-2 animate-in fade-in">
                                                        <div className="absolute -left-[33px] top-4 w-6 border-b-2 border-dashed border-indigo-500/30" />
                                                        <div className="bg-indigo-950/20 border border-dashed border-indigo-500/30 p-6 rounded-xl text-center flex flex-col items-center">
                                                            <ShieldCheck className="h-8 w-8 text-indigo-400/50 mb-2" />
                                                            <span className="text-indigo-300/70 font-semibold">No secondary programs detected</span>
                                                        </div>
                                                    </div>
                                                )}
                                            </div>
                                        </div>
                                    </CardContent>
                                </Card>

                                {/* Visual Connection Map (Network Activity) */}
                                <Card className="shadow-lg border-0 bg-card rounded-xl overflow-hidden flex flex-col h-full">
                                    <CardHeader className="bg-gradient-to-r from-muted/50 to-transparent border-b pb-4">
                                        <CardTitle className="flex items-center gap-2 text-xl font-black">
                                            <Network className="h-6 w-6 text-sky-500 shadow-[0_0_15px_rgba(14,165,233,0.5)]" /> 
                                            Who Did It Try To Talk To? (Internet Map)
                                        </CardTitle>
                                        <CardDescription className="text-base">
                                            Did the file secretly attempt to contact a hacker's remote server or website?
                                        </CardDescription>
                                    </CardHeader>
                                    <CardContent className="p-0 flex-1 relative bg-[#060813]">
                                        <div className="absolute inset-x-0 top-0 h-4 bg-gradient-to-b from-black/40 to-transparent z-10 pointer-events-none" />
                                        <div className="p-8 max-h-[400px] overflow-y-auto">
                                            {/* Center Origin Node */}
                                            <div className="flex justify-center mb-10 animate-in zoom-in duration-500">
                                                <div className="p-4 bg-sky-500/20 rounded-2xl border-2 border-sky-500 shadow-[0_0_30px_rgba(14,165,233,0.3)] flex flex-col items-center">
                                                    <Box className="w-8 h-8 text-white mb-1 drop-shadow-md" />
                                                    <span className="text-white font-bold text-sm bg-black/50 px-3 py-1 rounded-full">{report.filename}</span>
                                                </div>
                                            </div>
                                            
                                            <div className="grid grid-cols-2 gap-x-2 gap-y-8 relative">
                                                {/* Connecting Background Lines could go here */}

                                                {/* DNS Nodes */}
                                                <div className="space-y-4">
                                                    <div className="text-center">
                                                        <Badge variant="outline" className="text-xs border-sky-500/50 text-sky-400 bg-sky-500/10 font-black tracking-widest px-4 py-1 mb-6">DOMAINS CONTACTED</Badge>
                                                    </div>
                                                    {dynamicData?.network?.dns?.length > 0 ? dynamicData.network.dns.map((d: any, i: number) => (
                                                        <div key={i} className="flex flex-col items-center animate-in slide-in-from-bottom-4 fade-in" style={{ animationDelay: `${i * 150}ms` }}>
                                                            <ArrowDown className="h-6 w-6 text-sky-500/30 mb-2 animate-bounce" />
                                                            <div className="bg-card dark:bg-slate-900 border border-sky-500/30 p-3 rounded-lg shadow-lg w-full max-w-[200px] hover:border-sky-500 transition-colors cursor-default text-center">
                                                                <div className="flex justify-center mt-[-24px] mb-2"><Server className="w-6 h-6 text-sky-400 bg-card dark:bg-slate-900 p-1 rounded-full border border-sky-500/30" /></div>
                                                                <div className="text-foreground dark:text-sky-100 font-mono text-sm truncate px-2" title={d.request}>{d.request}</div>
                                                                <div className="text-[10px] text-sky-500/70 font-mono mt-1">{d.ip || 'Resolved'}</div>
                                                            </div>
                                                        </div>
                                                    )) : <div className="text-center text-slate-500 text-sm italic py-4">No domains requested</div>}
                                                </div>

                                                {/* HTTP Nodes */}
                                                <div className="space-y-4">
                                                    <div className="text-center">
                                                        <Badge variant="outline" className="text-xs border-rose-500/50 text-rose-400 bg-rose-500/10 font-black tracking-widest px-4 py-1 mb-6">DIRECT HTTP TRAFFIC</Badge>
                                                    </div>
                                                    {dynamicData?.network?.http?.length > 0 ? dynamicData.network.http.map((h: any, i: number) => (
                                                        <div key={i} className="flex flex-col items-center animate-in slide-in-from-bottom-4 fade-in" style={{ animationDelay: `${(i+5) * 150}ms` }}>
                                                            <ArrowDown className="h-6 w-6 text-rose-500/30 mb-2 animate-bounce" />
                                                            <div className="bg-card dark:bg-slate-900 border border-rose-500/30 p-3 rounded-lg shadow-lg w-full max-w-[200px] hover:border-rose-500 transition-colors cursor-default text-center">
                                                                <div className="flex justify-center mt-[-24px] mb-2"><Navigation className="w-6 h-6 text-rose-400 bg-card dark:bg-slate-900 p-1 rounded-full border border-rose-500/30" /></div>
                                                                <div className="flex justify-center mb-1">
                                                                    <Badge variant="destructive" className={cn("text-[8px] h-4 px-1", h.method === "POST" ? "bg-red-600" : "bg-blue-600")}>{h.method}</Badge>
                                                                </div>
                                                                <div className="text-rose-100 font-mono text-[10px] truncate px-1" title={h.host + h.uri}>{h.host}</div>
                                                                <div className="text-rose-500/50 font-mono text-[9px] truncate px-1" title={h.uri}>{h.uri}</div>
                                                            </div>
                                                        </div>
                                                    )) : <div className="text-center text-slate-500 text-sm italic py-4">No direct HTTP requests</div>}
                                                </div>
                                            </div>
                                        </div>
                                    </CardContent>
                                </Card>
                            </div>
                        </div>
                    )}
                </TabsContent>

                {/* === RAW DATA TAB === */}
                <TabsContent value="advanced">
                    <Card>
                        <CardHeader>
                            <CardTitle>Raw Analysis Data</CardTitle>
                        </CardHeader>
                        <CardContent>
                            <InfoBox>
                                This is the raw data output from our backend analysis engine. It contains all the technical details used to generate this report.
                            </InfoBox>
                            <div className="h-[500px] overflow-auto rounded-md border bg-black p-4 mt-4">
                                <pre className="text-xs font-mono text-green-500">
                                    {JSON.stringify(report, null, 2)}
                                </pre>
                            </div>
                        </CardContent>
                    </Card>
                </TabsContent>
            </Tabs>

            <ChatbotPanel 
                isOpen={isChatOpen} 
                onClose={() => setIsChatOpen(false)} 
                analysisId={id as string} 
                fileName={report.filename || "file"} 
            />
        </div>
    )
}
