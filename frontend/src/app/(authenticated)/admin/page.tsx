"use client"

import { useState, useEffect } from "react"
import axios from "axios"
import { Users, ShieldAlert, FileCode, Lock, Unlock, Upload, Trash2, FileWarning, RotateCcw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Badge } from "@/components/ui/badge"

export default function AdminPage() {
    const [users, setUsers] = useState<any[]>([])
    const [quarantined, setQuarantined] = useState<any[]>([])
    const [stats, setStats] = useState<any>(null)
    const [loading, setLoading] = useState(false)

    // Rule upload state
    const [ruleFile, setRuleFile] = useState<File | null>(null)
    const [ruleType, setRuleType] = useState('yara')
    const [uploadMsg, setUploadMsg] = useState("")

    const API_URL = "http://127.0.0.1:5000/api"

    useEffect(() => {
        const token = localStorage.getItem("token")
        if (token) {
            fetchUsers(token)
            fetchQuarantined(token)
            fetchStats(token)
        }
    }, [])

    const fetchStats = async (token: string) => {
        try {
            const res = await axios.get(`${API_URL}/admin/stats`, {
                headers: { Authorization: `Bearer ${token}` }
            })
            setStats(res.data)
        } catch (e) { console.error("Stats error", e) }
    }

    const fetchUsers = async (token: string) => {
        try {
            const res = await axios.get(`${API_URL}/admin/users`, {
                headers: { Authorization: `Bearer ${token}` }
            })
            setUsers(res.data.users || [])
        } catch (e) {
            console.error("Users error", e)
            setUsers([])
        }
    }

    const fetchQuarantined = async (token: string) => {
        try {
            const res = await axios.get(`${API_URL}/quarantine`, {
                headers: { Authorization: `Bearer ${token}` }
            })
            setQuarantined(res.data.files || [])
        } catch (e) {
            console.error("Quarantine error", e)
            setQuarantined([])
        }
    }

    const toggleUserStatus = async (userId: number, currentStatus: boolean) => {
        // Implement toggle logic in backend if needed, currently placeholder
        console.log("Toggle user", userId)
    }

    const deleteQuarantined = async (id: number) => {
        if (!confirm("Are you sure you want to permanently delete this file? This cannot be undone.")) return;

        try {
            const token = localStorage.getItem("token")
            await axios.delete(`${API_URL}/quarantine/${id}`, {
                headers: { Authorization: `Bearer ${token}` }
            })
            fetchQuarantined(token!)
            fetchStats(token!)
        } catch (e) {
            alert("Failed to delete file")
        }
    }

    const restoreQuarantined = async (id: number) => {
        if (!confirm("Are you sure you want to restore this file? It will be moved back to its original location.")) return;

        try {
            const token = localStorage.getItem("token")
            await axios.post(`${API_URL}/quarantine/${id}/restore`, {}, {
                headers: { Authorization: `Bearer ${token}` }
            })
            fetchQuarantined(token!)
            fetchStats(token!)
            alert("File restored successfully")
        } catch (e: any) {
            alert(e.response?.data?.error || "Failed to restore file")
        }
    }

    const handleRuleUpload = async (e: React.FormEvent) => {
        e.preventDefault()
        if (!ruleFile) return
        setLoading(true)
        // Placeholder for rule upload endpoint
        setTimeout(() => {
            setLoading(false)
            setUploadMsg("Rule upload simulation complete (Backend endpoint pending)")
            setRuleFile(null)
        }, 1000)
    }

    return (
        <div className="space-y-6">
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-3xl font-bold tracking-tight">Admin Console</h1>
                    <p className="text-muted-foreground">System management and threat mitigation</p>
                </div>
                {stats && (
                    <div className="flex gap-4">
                        <Card className="p-3 bg-muted/50 border-none">
                            <div className="text-xs font-medium uppercase text-muted-foreground">Malware Detected</div>
                            <div className="text-2xl font-bold text-destructive">{stats.malware_detected}</div>
                        </Card>
                        <Card className="p-3 bg-muted/50 border-none">
                            <div className="text-xs font-medium uppercase text-muted-foreground">Quarantined</div>
                            <div className="text-2xl font-bold text-orange-500">{stats.quarantined}</div>
                        </Card>
                        <Card className="p-3 bg-muted/50 border-none">
                            <div className="text-xs font-medium uppercase text-muted-foreground">Total Users</div>
                            <div className="text-2xl font-bold">{stats.users}</div>
                        </Card>
                    </div>
                )}
            </div>

            <Tabs defaultValue="quarantine" className="space-y-6">
                <TabsList className="w-full justify-start border-b rounded-none h-auto p-0 bg-transparent gap-6">
                    <TabsTrigger
                        value="quarantine"
                        className="data-[state=active]:bg-transparent data-[state=active]:shadow-none data-[state=active]:border-b-2 data-[state=active]:border-primary rounded-none px-4 py-3 gap-2 text-muted-foreground data-[state=active]:text-foreground font-medium transition-all"
                    >
                        <ShieldAlert className="h-4 w-4" /> Threat Vault
                    </TabsTrigger>
                    <TabsTrigger
                        value="users"
                        className="data-[state=active]:bg-transparent data-[state=active]:shadow-none data-[state=active]:border-b-2 data-[state=active]:border-primary rounded-none px-4 py-3 gap-2 text-muted-foreground data-[state=active]:text-foreground font-medium transition-all"
                    >
                        <Users className="h-4 w-4" /> User Access
                    </TabsTrigger>
                    <TabsTrigger
                        value="rules"
                        className="data-[state=active]:bg-transparent data-[state=active]:shadow-none data-[state=active]:border-b-2 data-[state=active]:border-primary rounded-none px-4 py-3 gap-2 text-muted-foreground data-[state=active]:text-foreground font-medium transition-all"
                    >
                        <FileCode className="h-4 w-4" /> Detection Signatures
                    </TabsTrigger>
                </TabsList>

                {/* THREAT VAULT TAB (Ex-Quarantine) */}
                <TabsContent value="quarantine">
                    <Card>
                        <CardHeader>
                            <CardTitle>Threat Vault</CardTitle>
                            <CardDescription>
                                Secure containment for dangerous files. Items here are moved to an isolated quarantine folder and renamed to prevent execution.
                            </CardDescription>
                        </CardHeader>
                        <CardContent>
                            <div className="rounded-md border">
                                <Table>
                                    <TableHeader>
                                        <TableRow>
                                            <TableHead>Filename</TableHead>
                                            <TableHead>Threat Type</TableHead>
                                            <TableHead>Date Captured</TableHead>
                                            <TableHead>Captured By</TableHead>
                                            <TableHead className="text-right">Actions</TableHead>
                                        </TableRow>
                                    </TableHeader>
                                    <TableBody>
                                        {quarantined.length === 0 ? (
                                            <TableRow>
                                                <TableCell colSpan={5} className="text-center py-8 text-muted-foreground">
                                                    The vault is empty. No active threats.
                                                </TableCell>
                                            </TableRow>
                                        ) : quarantined.map((file) => (
                                            <TableRow key={file.id}>
                                                <TableCell className="font-medium">
                                                    <div className="flex items-center gap-2">
                                                        <FileWarning className="h-4 w-4 text-destructive" />
                                                        {file.filename}
                                                    </div>
                                                </TableCell>
                                                <TableCell>
                                                    <Badge variant="outline" className="text-xs border-destructive/50 text-destructive bg-destructive/10">
                                                        {file.reason}
                                                    </Badge>
                                                </TableCell>
                                                <TableCell className="text-xs">
                                                    {new Date(file.quarantined_at).toLocaleString()}
                                                </TableCell>
                                                <TableCell className="text-xs">{file.quarantined_by}</TableCell>
                                                <TableCell className="text-right">
                                                    <div className="flex items-center justify-end gap-2">
                                                        <Button
                                                            variant="outline"
                                                            size="sm"
                                                            className="h-8 text-green-600 border-green-600/50 hover:bg-green-600/10"
                                                            onClick={() => restoreQuarantined(file.id)}
                                                        >
                                                            <RotateCcw className="h-4 w-4 mr-2" />
                                                            Restore
                                                        </Button>
                                                        <Button
                                                            variant="destructive"
                                                            size="sm"
                                                            className="h-8"
                                                            onClick={() => deleteQuarantined(file.id)}
                                                        >
                                                            <Trash2 className="h-4 w-4 mr-2" />
                                                            Destroy
                                                        </Button>
                                                    </div>
                                                </TableCell>
                                            </TableRow>
                                        ))}
                                    </TableBody>
                                </Table>
                            </div>
                        </CardContent>
                    </Card>
                </TabsContent>

                {/* USERS TAB */}
                <TabsContent value="users">
                    <Card>
                        <CardHeader>
                            <CardTitle>User Access</CardTitle>
                            <CardDescription>Manage who can access the security dashboard.</CardDescription>
                        </CardHeader>
                        <CardContent>
                            <div className="rounded-md border">
                                <Table>
                                    <TableHeader>
                                        <TableRow>
                                            <TableHead>Username</TableHead>
                                            <TableHead>Email</TableHead>
                                            <TableHead>Role</TableHead>
                                            <TableHead>Status</TableHead>
                                            <TableHead>Last Active</TableHead>
                                        </TableRow>
                                    </TableHeader>
                                    <TableBody>
                                        {users.map(user => (
                                            <TableRow key={user.id}>
                                                <TableCell className="font-medium">{user.username}</TableCell>
                                                <TableCell className="text-muted-foreground">{user.email}</TableCell>
                                                <TableCell>
                                                    <Badge variant={user.is_admin ? "default" : "secondary"}>
                                                        {user.is_admin ? 'Admin' : 'Analyst'}
                                                    </Badge>
                                                </TableCell>
                                                <TableCell>
                                                    <div className="flex items-center gap-2">
                                                        <div className={`h-2 w-2 rounded-full ${user.is_active ? 'bg-green-500' : 'bg-red-500'}`} />
                                                        <span className="text-xs">{user.is_active ? 'Active' : 'Inactive'}</span>
                                                    </div>
                                                </TableCell>
                                                <TableCell className="text-xs text-muted-foreground">
                                                    {user.last_login ? new Date(user.last_login).toLocaleString() : 'Never'}
                                                </TableCell>
                                            </TableRow>
                                        ))}
                                    </TableBody>
                                </Table>
                            </div>
                        </CardContent>
                    </Card>
                </TabsContent>

                {/* SIGNATURES TAB (Ex-Rules) */}
                <TabsContent value="rules">
                    <Card className="max-w-xl">
                        <CardHeader>
                            <CardTitle>Detection Signatures</CardTitle>
                            <CardDescription>Upload new threat patterns (YARA rules) to enhance detection.</CardDescription>
                        </CardHeader>
                        <CardContent>
                            <form onSubmit={handleRuleUpload} className="space-y-4">
                                <div className="space-y-2">
                                    <Label>Signature Type</Label>
                                    <div className="flex gap-4">
                                        <Button
                                            type="button"
                                            variant={ruleType === 'yara' ? 'default' : 'outline'}
                                            onClick={() => setRuleType('yara')}
                                        >
                                            YARA Rule
                                        </Button>
                                        <Button
                                            type="button"
                                            variant={ruleType === 'cuckoo' ? 'default' : 'outline'}
                                            onClick={() => setRuleType('cuckoo')}
                                        >
                                            Behavior Config
                                        </Button>
                                    </div>
                                </div>

                                <div className="space-y-2">
                                    <Label>Select File</Label>
                                    <Input
                                        type="file"
                                        onChange={(e) => setRuleFile(e.target.files?.[0] || null)}
                                    />
                                </div>

                                {uploadMsg && (
                                    <div className={`text-sm ${uploadMsg.includes('failed') ? 'text-destructive' : 'text-green-500'}`}>
                                        {uploadMsg}
                                    </div>
                                )}

                                <Button type="submit" disabled={!ruleFile || loading}>
                                    {loading ? 'Uploading...' : 'Upload Signature'}
                                </Button>
                            </form>
                        </CardContent>
                    </Card>
                </TabsContent>
            </Tabs>
        </div>
    )
}
