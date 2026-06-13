"use client"

import { useEffect, useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import axios from "axios"
import {
    Upload, FileText, AlertTriangle, CheckCircle, Activity,
    ShieldAlert, ShieldCheck, Radar, Server, RefreshCw,
    Code, Terminal, FileArchive, FileImage, File
} from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, BarChart, Bar, XAxis, YAxis, CartesianGrid } from "recharts"

export default function DashboardPage() {
    const router = useRouter()
    const [stats, setStats] = useState<any>(null)
    const [recentFiles, setRecentFiles] = useState<any[]>([])
    const [loading, setLoading] = useState(true)

    const API_URL = "http://127.0.0.1:5000/api"

    const getFileIcon = (filename: string) => {
        const ext = filename.split('.').pop()?.toLowerCase()
        if (['exe', 'dll', 'msi'].includes(ext || '')) return <Terminal className="h-4 w-4 text-primary" />
        if (['pdf', 'doc', 'docx'].includes(ext || '')) return <FileText className="h-4 w-4 text-foreground/70" />
        if (['zip', 'rar', '7z', 'tar'].includes(ext || '')) return <FileArchive className="h-4 w-4 text-yellow-600" />
        if (['js', 'py', 'sh', 'php', 'pl'].includes(ext || '')) return <Code className="h-4 w-4 text-foreground/70" />
        if (['jpg', 'png', 'gif'].includes(ext || '')) return <FileImage className="h-4 w-4 text-foreground/70" />
        return <File className="h-4 w-4 text-muted-foreground" />
    }

    const fetchData = async () => {
        setLoading(true)
        try {
            const token = localStorage.getItem("token")
            const config = { headers: { Authorization: `Bearer ${token}` } }

            // Fetch Stats
            const statsRes = await axios.get(`${API_URL}/stats`, config)
            setStats(statsRes.data)

            // Fetch Recent
            const recentRes = await axios.get(`${API_URL}/results?page=1&per_page=10`, config)
            setRecentFiles(recentRes.data.results || [])

        } catch (err: any) {
            if (err.response?.status === 401) {
                console.log("Session expired. Redirecting to login...")
                localStorage.removeItem("token")
                localStorage.removeItem("user")
                router.push("/login")
            } else {
                console.error("Dashboard fetch error", err)
            }
        } finally {
            setLoading(false)
        }
    }

    useEffect(() => {
        fetchData()
        const interval = setInterval(fetchData, 30000)
        return () => clearInterval(interval)
    }, [])

    if (loading && !stats) {
        return (
            <div className="flex h-full items-center justify-center bg-background">
                <div className="flex flex-col items-center gap-4">
                    <Radar className="h-16 w-16 text-primary animate-spin" />
                    <p className="text-primary font-mono tracking-widest text-sm">INITIALIZING SECURITY GRID...</p>
                </div>
            </div>
        )
    }

    const pieData = stats ? [
        { name: 'Malicious', value: stats.malware_detected },
        { name: 'Clean', value: stats.total_files_analyzed - stats.malware_detected },
    ] : []

    const riskData = stats?.risk_breakdown ? [
        { name: 'CRITICAL', count: stats.risk_breakdown.CRITICAL || 0 },
        { name: 'HIGH', count: stats.risk_breakdown.HIGH || 0 },
        { name: 'MEDIUM', count: stats.risk_breakdown.MEDIUM || 0 },
        { name: 'LOW', count: stats.risk_breakdown.LOW || 0 },
        { name: 'MINIMAL', count: stats.risk_breakdown.MINIMAL || 0 },
    ] : []

    return (
        <div className="space-y-6">
            {/* Header */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-border/40 pb-4">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight flex items-center gap-3 text-foreground">
                        <ShieldCheck className="h-8 w-8 text-primary" />
                        My Security Dashboard
                    </h1>
                    <p className="text-muted-foreground text-sm mt-1">
                        Overview of your scanned files and security status.
                    </p>
                </div>
                <div className="flex items-center gap-4">
                    <Button variant="outline" size="sm" onClick={fetchData} className="border-primary/20 hover:bg-primary/10 text-primary">
                        <RefreshCw className={`h-4 w-4 mr-2 ${loading ? 'animate-spin' : ''}`} />
                        Refresh Data
                    </Button>
                    <Link href="/upload">
                        <Button size="lg" className="bg-primary hover:bg-primary/90 shadow-lg text-primary-foreground font-bold tracking-wider">
                            <Upload className="mr-2 h-4 w-4" />
                            START NEW ANALYSIS
                        </Button>
                    </Link>
                </div>
            </div>

            {/* Metrics Grid */}
            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
                <Card>
                    <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                        <CardTitle className="text-sm font-medium">Files Scanned</CardTitle>
                        <FileText className="h-4 w-4 text-muted-foreground" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold">{stats?.total_files_analyzed || 0}</div>
                        <p className="text-xs text-muted-foreground">Total files processed</p>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                        <CardTitle className="text-sm font-medium">Threats Found</CardTitle>
                        <ShieldAlert className="h-4 w-4 text-destructive" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold text-destructive">{stats?.malware_detected || 0}</div>
                        <p className="text-xs text-muted-foreground">Malicious files identified</p>
                    </CardContent>
                </Card>

                <Card>
                    <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
                        <CardTitle className="text-sm font-medium">Clean Files</CardTitle>
                        <ShieldCheck className="h-4 w-4 text-green-600" />
                    </CardHeader>
                    <CardContent>
                        <div className="text-2xl font-bold text-green-600">
                            {(stats?.total_files_analyzed || 0) - (stats?.malware_detected || 0)}
                        </div>
                        <p className="text-xs text-muted-foreground">Files declared safe</p>
                    </CardContent>
                </Card>

                <Card className="bg-primary/5 border-primary/20">
                    <CardContent className="pt-6">
                        <Link href="/upload" className="w-full">
                            <Button className="w-full h-12 text-lg shadow-md" size="lg">
                                <Upload className="mr-2 h-5 w-5" /> START NEW ANALYSIS
                            </Button>
                        </Link>
                    </CardContent>
                </Card>
            </div>

            {/* Main Visuals Area */}
            <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-7">
                {/* Recent Activity Table */}
                <Card className="col-span-4 border-border/60 bg-card/40 backdrop-blur-sm shadow-sm">
                    <CardHeader>
                        <CardTitle className="flex items-center gap-2">
                            <Activity className="h-5 w-5 text-primary" />
                            Recent Activity
                        </CardTitle>
                        <CardDescription>Real-time security events</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <div className="rounded-md border border-border/50 overflow-hidden">
                            <Table>
                                <TableHeader className="bg-muted/50">
                                    <TableRow>
                                        <TableHead className="font-mono text-xs uppercase">Timestamp</TableHead>
                                        <TableHead className="font-mono text-xs uppercase">Type</TableHead>
                                        <TableHead className="font-mono text-xs uppercase">File Name</TableHead>
                                        <TableHead className="font-mono text-xs uppercase">Result</TableHead>
                                        <TableHead className="font-mono text-xs uppercase text-right">Threat Level</TableHead>
                                        <TableHead className="w-[80px]"></TableHead>
                                    </TableRow>
                                </TableHeader>
                                <TableBody>
                                    {recentFiles.length === 0 ? (
                                        <TableRow>
                                            <TableCell colSpan={6} className="text-center py-8 text-muted-foreground font-mono">
                                                Waiting for analysis...
                                            </TableCell>
                                        </TableRow>
                                    ) : (
                                        recentFiles.map((file: any) => (
                                            <TableRow key={file.id} className="hover:bg-muted/30 transition-colors border-b border-border/40">
                                                <TableCell className="font-mono text-xs text-muted-foreground">
                                                    {new Date().toLocaleTimeString()}
                                                </TableCell>
                                                <TableCell>
                                                    {getFileIcon(file.filename)}
                                                </TableCell>
                                                <TableCell className="font-medium font-mono text-xs truncate max-w-[150px] text-foreground" title={file.filename}>
                                                    {file.filename}
                                                </TableCell>
                                                <TableCell>
                                                    <span className={`inline-flex items-center px-2 py-0.5 rounded-sm text-xs font-medium font-mono uppercase border ${file.risk_score > 70
                                                        ? 'bg-destructive/10 text-destructive border-destructive/20'
                                                        : file.risk_score > 30
                                                            ? 'bg-yellow-100 text-yellow-700 border-yellow-200'
                                                            : 'bg-green-100 text-green-700 border-green-200'
                                                        }`}>
                                                        {file.risk_score > 70 ? 'MALICIOUS' : file.risk_score > 30 ? 'SUSPICIOUS' : 'BENIGN'}
                                                    </span>
                                                </TableCell>
                                                <TableCell className="text-right font-mono text-sm">
                                                    <span className={file.risk_score > 70 ? 'text-destructive font-bold' : 'text-foreground/80'}>
                                                        {file.risk_score}
                                                    </span>
                                                    <span className="text-muted-foreground text-xs">/100</span>
                                                </TableCell>

                                                <TableCell>
                                                    <Link href={`/report/${file.id}`}>
                                                        <Button variant="ghost" size="icon" className="h-8 w-8 hover:text-primary">
                                                            <Activity className="h-4 w-4" />
                                                        </Button>
                                                    </Link>
                                                </TableCell>
                                            </TableRow>
                                        ))
                                    )}
                                </TableBody>
                            </Table>
                        </div>
                    </CardContent>
                </Card>

                {/* Visualizations Column */}
                <div className="col-span-3 space-y-6">
                    {/* Scan Results Chart */}
                    <Card className="border-border/60 bg-card/40 backdrop-blur-sm">
                        <CardHeader className="pb-2">
                            <CardTitle className="text-sm font-medium uppercase text-muted-foreground">Scan Results</CardTitle>
                        </CardHeader>
                        <CardContent className="h-[200px]">
                            <ResponsiveContainer width="100%" height="100%">
                                <PieChart>
                                    <Pie
                                        data={pieData}
                                        cx="50%"
                                        cy="50%"
                                        innerRadius={50}
                                        outerRadius={70}
                                        paddingAngle={5}
                                        dataKey="value"
                                        stroke="none"
                                    >
                                        {pieData.map((entry, index) => (
                                            <Cell
                                                key={`cell-${index}`}
                                                fill={index === 0 ? 'hsl(var(--destructive))' : 'hsl(var(--primary))'}
                                            />
                                        ))}
                                    </Pie>
                                    <Tooltip
                                        contentStyle={{ backgroundColor: 'hsl(var(--card))', borderColor: 'hsl(var(--border))', borderRadius: '8px' }}
                                        itemStyle={{ color: 'hsl(var(--foreground))', fontFamily: 'monospace' }}
                                    />
                                </PieChart>
                            </ResponsiveContainer>
                            <div className="flex justify-center gap-6 text-sm">
                                <div className="flex items-center gap-2">
                                    <div className="h-3 w-3 rounded-full bg-destructive" />
                                    <span className="text-muted-foreground">Unsafe</span>
                                </div>
                                <div className="flex items-center gap-2">
                                    <div className="h-3 w-3 rounded-full bg-primary" />
                                    <span className="text-muted-foreground">Safe</span>
                                </div>
                            </div>
                        </CardContent>
                    </Card>

                    {/* Threat Trend Chart */}
                    {/* Threat Trend Chart */}
                    <Card className="border-border/60 bg-card/40 backdrop-blur-sm">
                        <CardHeader className="pb-2">
                            <CardTitle className="text-sm font-medium uppercase text-muted-foreground">Risk Distribution</CardTitle>
                        </CardHeader>
                        <CardContent className="h-[200px]">
                            <ResponsiveContainer width="100%" height="100%">
                                <BarChart data={riskData}>
                                    <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="hsl(var(--border))" opacity={0.4} />
                                    <XAxis dataKey="name" stroke="hsl(var(--muted-foreground))" fontSize={10} tickLine={false} axisLine={false} />
                                    <YAxis stroke="hsl(var(--muted-foreground))" fontSize={12} tickLine={false} axisLine={false} allowDecimals={false} />
                                    <Tooltip
                                        contentStyle={{ backgroundColor: 'hsl(var(--card))', borderColor: 'hsl(var(--border))', borderRadius: '8px' }}
                                        cursor={{ fill: 'hsl(var(--muted)/0.2)' }}
                                    />
                                    <Bar dataKey="count" fill="hsl(var(--primary))" radius={[4, 4, 0, 0]}>
                                        {riskData.map((entry, index) => (
                                            <Cell key={`cell-${index}`} fill={
                                                entry.name === 'CRITICAL' ? '#ef4444' :
                                                    entry.name === 'HIGH' ? '#f97316' :
                                                        entry.name === 'MEDIUM' ? '#eab308' :
                                                            entry.name === 'LOW' ? '#22c55e' : '#3b82f6'
                                            } />
                                        ))}
                                    </Bar>
                                </BarChart>
                            </ResponsiveContainer>
                        </CardContent>
                    </Card>
                </div>
            </div>
        </div>
    )
}
