"use client"

import { useState, useEffect } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import axios from "axios"
import {
    Search, ChevronLeft, ChevronRight, File, SlidersHorizontal, Eye,
    Calendar, ShieldAlert, Archive, Filter, X,
    Code, Terminal, FileArchive, FileImage, FileText, Trash2
} from "lucide-react"

import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { cn } from "@/lib/utils"

export default function HistoryPage() {
    const router = useRouter()
    const [data, setData] = useState<any[]>([])
    const [loading, setLoading] = useState(true)
    const [page, setPage] = useState(1)
    const [totalPages, setTotalPages] = useState(1)
    const API_URL = "http://127.0.0.1:5000/api"

    const fetchData = async () => {
        setLoading(true)
        try {
            const token = localStorage.getItem("token")
            const response = await axios.get(`${API_URL}/results`, {
                params: { page, limit: 10 },
                headers: { Authorization: `Bearer ${token}` }
            })
            setData(response.data.results || [])
            setTotalPages(response.data.pages || 1)
        } catch (error: any) {
            if (error.response?.status === 401) {
                console.log("Session expired. Redirecting to login...")
                localStorage.removeItem("token")
                localStorage.removeItem("user")
                router.push("/login")
            } else {
                console.error("Failed to fetch history:", error)
            }
        } finally {
            setLoading(false)
        }
    }

    useEffect(() => {
        fetchData()
    }, [page])

    const handleDelete = async (id: string, e: React.MouseEvent) => {
        e.preventDefault() // Prevent link navigation if inside a row click
        if (!confirm("Are you sure you want to delete this report? This action cannot be undone.")) return

        try {
            const token = localStorage.getItem("token")
            await axios.delete(`${API_URL}/results/${id}`, {
                headers: { Authorization: `Bearer ${token}` }
            })
            // Remove from local state
            setData(prev => prev.filter(item => item._id !== id))
        } catch (err) {
            console.error("Failed to delete report", err)
            alert("Failed to delete report")
        }
    }

    const getFileIcon = (filename: string) => {
        const ext = filename.split('.').pop()?.toLowerCase()
        if (['exe', 'dll', 'msi'].includes(ext || '')) return <Terminal className="h-4 w-4 text-primary" />
        if (['pdf', 'doc', 'docx'].includes(ext || '')) return <FileText className="h-4 w-4 text-foreground/70" />
        if (['zip', 'rar', '7z', 'tar'].includes(ext || '')) return <FileArchive className="h-4 w-4 text-yellow-600" />
        if (['js', 'py', 'sh', 'php', 'pl'].includes(ext || '')) return <Code className="h-4 w-4 text-foreground/70" />
        if (['jpg', 'png', 'gif'].includes(ext || '')) return <FileImage className="h-4 w-4 text-foreground/70" />
        return <File className="h-4 w-4 text-muted-foreground" />
    }

    return (
        <div className="space-y-6">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight">Analysis History</h1>
                    <p className="text-muted-foreground">
                        View and manage your past file analysis reports.
                    </p>
                </div>
            </div>

            <Card className="border-border/60 bg-card/40 backdrop-blur-sm shadow-sm">
                <CardHeader>
                    <CardTitle>Reports</CardTitle>
                    <CardDescription>
                        A list of all files processed by the system.
                    </CardDescription>
                </CardHeader>
                <CardContent>
                    <div className="rounded-md border border-border/50 overflow-hidden">
                        <Table>
                            <TableHeader className="bg-muted/50">
                                <TableRow>
                                    <TableHead className="font-mono text-xs uppercase">File</TableHead>
                                    <TableHead className="font-mono text-xs uppercase">Type</TableHead>
                                    <TableHead className="font-mono text-xs uppercase">Date</TableHead>
                                    <TableHead className="font-mono text-xs uppercase">Status</TableHead>
                                    <TableHead className="font-mono text-xs uppercase">Risk</TableHead>
                                    <TableHead className="text-right font-mono text-xs uppercase">Actions</TableHead>
                                </TableRow>
                            </TableHeader>
                            <TableBody>
                                {loading ? (
                                    <TableRow>
                                        <TableCell colSpan={6} className="h-24 text-center">
                                            Loading...
                                        </TableCell>
                                    </TableRow>
                                ) : data.length === 0 ? (
                                    <TableRow>
                                        <TableCell colSpan={6} className="h-24 text-center">
                                            No reports found.
                                        </TableCell>
                                    </TableRow>
                                ) : (
                                    data.map((item, index) => (
                                        <TableRow key={item._id || index} className="hover:bg-muted/30 transition-colors border-b border-border/40">
                                            <TableCell className="font-medium">
                                                <div className="flex items-center gap-3">
                                                    <div className="p-2 rounded-md bg-secondary/50">
                                                        {getFileIcon(item.filename)}
                                                    </div>
                                                    <div>
                                                        <p className="font-mono text-sm truncate max-w-[200px]" title={item.filename}>{item.filename}</p>
                                                        <p className="font-mono text-[10px] text-muted-foreground truncate max-w-[150px]">{item.file_hash?.substring(0, 12)}...</p>
                                                    </div>
                                                </div>
                                            </TableCell>
                                            <TableCell className="font-mono text-xs text-muted-foreground">
                                                {item.filename.split('.').pop()?.toUpperCase() || 'UNKNOWN'}
                                            </TableCell>
                                            <TableCell className="text-sm text-muted-foreground font-mono">
                                                <div className="flex items-center gap-2">
                                                    <Calendar className="h-3 w-3" />
                                                    {new Date(item.created_at).toLocaleDateString()}
                                                </div>
                                                <div className="text-[10px] opacity-70 pl-5">
                                                    {new Date(item.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                                </div>
                                            </TableCell>
                                            <TableCell>
                                                <span className={cn(
                                                    "inline-flex items-center px-2 py-1 rounded text-[10px] font-bold font-mono uppercase border",
                                                    item.analysis_status === 'success'
                                                        ? "bg-green-500/10 text-green-500 border-green-500/20"
                                                        : item.analysis_status === 'processing'
                                                            ? "bg-blue-500/10 text-blue-500 border-blue-500/20"
                                                            : "bg-destructive/10 text-destructive border-destructive/20"
                                                )}>
                                                    {item.analysis_status === 'success' ? 'COMPLETED' : item.analysis_status}
                                                </span>
                                            </TableCell>
                                            <TableCell>
                                                <div className="flex items-center gap-2">
                                                    <div className="h-1.5 w-16 bg-secondary/50 rounded-full overflow-hidden">
                                                        <div
                                                            className={cn("h-full rounded-full",
                                                                item.risk_score >= 8 ? "bg-red-500" :
                                                                    item.risk_score >= 6 ? "bg-orange-500" :
                                                                        item.risk_score >= 4 ? "bg-yellow-500" : "bg-green-500")}
                                                            style={{ width: `${Math.min(item.risk_score * 10, 100)}%` }}
                                                        />
                                                    </div>
                                                    <span className={cn(
                                                        "text-xs font-bold font-mono",
                                                        item.risk_score >= 8 ? "text-red-500" :
                                                            item.risk_score >= 6 ? "text-orange-500" :
                                                                item.risk_score >= 4 ? "text-yellow-500" : "text-green-500"
                                                    )}>
                                                        {item.risk_score ? item.risk_score.toFixed(1) : '0.0'}
                                                    </span>
                                                </div>
                                            </TableCell>
                                            <TableCell className="text-right">
                                                <div className="flex items-center justify-end gap-2">
                                                    <Link href={`/report/${item._id}`}>
                                                        <Button variant="ghost" size="sm" className="hover:text-primary hover:bg-primary/10">
                                                            <Eye className="h-4 w-4 mr-1" />
                                                            <span className="font-mono text-xs">REPORT</span>
                                                        </Button>
                                                    </Link>
                                                    <Button
                                                        variant="ghost"
                                                        size="sm"
                                                        className="hover:text-destructive hover:bg-destructive/10 text-muted-foreground"
                                                        onClick={(e) => handleDelete(item._id, e)}
                                                    >
                                                        <Trash2 className="h-4 w-4" />
                                                        <span className="sr-only">Delete</span>
                                                    </Button>
                                                </div>
                                            </TableCell>
                                        </TableRow>
                                    ))
                                )}
                            </TableBody>
                        </Table>
                    </div>

                    {/* Pagination settings */}
                    <div className="flex items-center justify-between border-t border-border/40 pt-4 mt-4">
                        <div className="text-xs text-muted-foreground font-mono">
                            SHOWING {(page - 1) * 10 + 1}-{Math.min(page * 10, page * 10 - (10 - data.length))} OF RECORDS
                        </div>
                        <div className="flex items-center space-x-2">
                            <Button
                                variant="outline"
                                size="sm"
                                onClick={() => setPage(p => Math.max(1, p - 1))}
                                disabled={page === 1 || loading}
                                className="h-8 border-primary/20 text-primary hover:bg-primary/10"
                            >
                                <ChevronLeft className="h-4 w-4" />
                            </Button>
                            <div className="text-xs font-mono font-bold px-2">
                                PAGE {page} / {totalPages}
                            </div>
                            <Button
                                variant="outline"
                                size="sm"
                                onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                                disabled={page === totalPages || loading}
                                className="h-8 border-primary/20 text-primary hover:bg-primary/10"
                            >
                                <ChevronRight className="h-4 w-4" />
                            </Button>
                        </div>
                    </div>
                </CardContent>
            </Card>
        </div>
    )
}
