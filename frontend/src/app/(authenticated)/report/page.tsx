"use client"

import { useState, useEffect } from "react"
import Link from "next/link"
import axios from "axios"
import { FileText, Search, Filter, ArrowRight, Clock, ShieldCheck, ShieldAlert, File } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Card, CardContent, CardDescription, CardHeader, CardTitle, CardFooter } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { cn } from "@/lib/utils"

export default function ReportIndexPage() {
    const [reports, setReports] = useState<any[]>([])
    const [loading, setLoading] = useState(true)
    const [search, setSearch] = useState("")

    const API_URL = "http://127.0.0.1:5000/api"

    useEffect(() => {
        fetchReports()
    }, [])

    const fetchReports = async () => {
        try {
            const token = localStorage.getItem("token")
            // Reusing history endpoint but we'll filter for completion on frontend for now
            // In a real app we'd want ?status=completed
            const res = await axios.get(`${API_URL}/results?page=1&per_page=50`, {
                headers: { Authorization: `Bearer ${token}` }
            })
            // API returns { results: [], ... }
            const data = res.data.results || []
            // Filter only completed or having a risk score (implies analysis done)
            const completed = data.filter((r: any) => r.status === 'completed' || r.risk_score !== undefined)
            setReports(completed)
        } catch (err) {
            console.error(err)
        } finally {
            setLoading(false)
        }
    }

    const filteredReports = reports.filter(r =>
        r.filename.toLowerCase().includes(search.toLowerCase()) ||
        r.file_hash?.toLowerCase().includes(search.toLowerCase())
    )

    const getRiskBadge = (score: number) => {
        if (score >= 80) return <Badge className="bg-destructive hover:bg-destructive/90">CRITICAL</Badge>
        if (score >= 60) return <Badge className="bg-orange-500 hover:bg-orange-600">MALICIOUS</Badge>
        if (score >= 30) return <Badge className="bg-yellow-500 text-black hover:bg-yellow-600">SUSPICIOUS</Badge>
        return <Badge className="bg-green-500 hover:bg-green-600">BENIGN</Badge>
    }

    return (
        <div className="space-y-8 animate-in fade-in duration-500">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b pb-6">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight">Intelligence Reports</h1>
                    <p className="text-muted-foreground mt-1">
                        Access detailed forensic analysis of analyzed artifacts.
                    </p>
                </div>
                <div className="flex items-center gap-2">
                    <div className="relative w-full md:w-64">
                        <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                        <Input
                            type="search"
                            placeholder="Search reports..."
                            className="pl-9"
                            value={search}
                            onChange={(e) => setSearch(e.target.value)}
                        />
                    </div>
                </div>
            </div>

            {loading ? (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                    {[1, 2, 3].map(i => (
                        <Card key={i} className="animate-pulse">
                            <CardHeader className="h-24 bg-muted/50" />
                            <CardContent className="h-32" />
                        </Card>
                    ))}
                </div>
            ) : filteredReports.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-20 text-center border rounded-lg bg-muted/10">
                    <FileText className="h-12 w-12 text-muted-foreground mb-4" />
                    <h3 className="text-lg font-semibold">No Reports Found</h3>
                    <p className="text-muted-foreground max-w-sm mt-2">
                        Complete an analysis to generate a forensic report.
                    </p>
                    <Link href="/upload">
                        <Button className="mt-4" variant="outline">Start Analysis</Button>
                    </Link>
                </div>
            ) : (
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
                    {filteredReports.map((report) => (
                        <Link href={`/report/${report._id}`} key={report._id} className="block group">
                            <Card className="h-full transition-all hover:border-primary/50 hover:shadow-md overflow-hidden">
                                <div className={cn(
                                    "h-2 w-full",
                                    report.risk_score >= 80 ? "bg-destructive" :
                                        report.risk_score >= 60 ? "bg-orange-500" :
                                            report.risk_score >= 30 ? "bg-yellow-500" : "bg-green-500"
                                )} />
                                <CardHeader className="pb-3">
                                    <div className="flex justify-between items-start">
                                        <div className="p-2 bg-primary/10 rounded-lg">
                                            <File className="h-6 w-6 text-primary" />
                                        </div>
                                        {getRiskBadge(report.risk_score || 0)}
                                    </div>
                                    <CardTitle className="mt-4 truncate text-lg group-hover:text-primary transition-colors">
                                        {report.filename}
                                    </CardTitle>
                                    <CardDescription className="truncate font-mono text-xs">
                                        {report.file_hash}
                                    </CardDescription>
                                </CardHeader>
                                <CardContent>
                                    <div className="flex items-center gap-4 text-sm text-muted-foreground">
                                        <div className="flex items-center gap-1">
                                            <ShieldAlert className="h-4 w-4" />
                                            <span>Score: {report.risk_score || 0}/100</span>
                                        </div>
                                        <div className="flex items-center gap-1">
                                            <Clock className="h-4 w-4" />
                                            <span>
                                                {report.created_at ? new Date(report.created_at).toLocaleDateString() : 'Unknown'}
                                            </span>
                                        </div>
                                    </div>
                                </CardContent>
                                <CardFooter className="pt-0">
                                    <Button variant="ghost" className="w-full justify-between group-hover:bg-primary/5">
                                        View Full Report <ArrowRight className="h-4 w-4" />
                                    </Button>
                                </CardFooter>
                            </Card>
                        </Link>
                    ))}
                </div>
            )}
        </div>
    )
}
