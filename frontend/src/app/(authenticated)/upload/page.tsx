"use client"

import { useState, useCallback } from "react"
import { useRouter } from "next/navigation"
import { useDropzone } from "react-dropzone"
import axios from "axios"
import SparkMD5 from "spark-md5"
import { Upload, X, File, Shield, AlertCircle, CheckCircle } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Progress } from "@/components/ui/progress"
// import { Link } from "lucide-react" // Remove this unused import
import { Checkbox } from "@/components/ui/checkbox"
import { Label } from "@/components/ui/label"

export default function UploadPage() {
    const router = useRouter()
    const [file, setFile] = useState<File | null>(null)
    const [progress, setProgress] = useState(0)
    const [status, setStatus] = useState<string>("") // idle, hashing, checking, uploading, analyzing, success, error, dedup
    const [error, setError] = useState("")
    const [analysisId, setAnalysisId] = useState("")

    // Analysis configuration
    const [runStatic, setRunStatic] = useState(true)
    const [runDynamic, setRunDynamic] = useState(true)

    const API_URL = "http://127.0.0.1:5000/api"

    const onDrop = useCallback((acceptedFiles: File[]) => {
        const selected = acceptedFiles[0]
        if (!selected) return

        // Limit check (50MB)
        if (selected.size > 50 * 1024 * 1024) {
            setError("File exceeds 50MB limit.")
            return
        }

        // Double extension check (simple)
        if (selected.name.match(/\.[a-zA-Z0-9]+\.exe$/i)) {
            // Warning or Block? Requirement says "validation".
            // We can block it or warn. Let's block for safety as per "Double Extension Check"
            setError("Potential double extension attack detected (e.g. .pdf.exe). Upload rejected.")
            return
        }

        setFile(selected)
        setError("")
        setStatus("idle")
        setProgress(0)
    }, [])

    const { getRootProps, getInputProps, isDragActive } = useDropzone({
        onDrop,
        maxFiles: 1,
        multiple: false
    })

    const calculateHash = (file: File): Promise<string> => {
        return new Promise((resolve, reject) => {
            const chunkSize = 2097152 // 2MB
            const chunks = Math.ceil(file.size / chunkSize)
            const spark = new SparkMD5.ArrayBuffer()
            const fileReader = new FileReader()
            let currentChunk = 0

            fileReader.onload = (e) => {
                if (e.target?.result) {
                    spark.append(e.target.result as ArrayBuffer)
                }
                currentChunk++

                if (currentChunk < chunks) {
                    loadNext()
                } else {
                    resolve(spark.end())
                }
            }

            fileReader.onerror = () => reject("Hash calculation failed")

            function loadNext() {
                const start = currentChunk * chunkSize
                const end = start + chunkSize >= file.size ? file.size : start + chunkSize
                fileReader.readAsArrayBuffer(file.slice(start, end))
            }

            loadNext()
        })
    }

    const handleUpload = async () => {
        if (!file) return
        if (!runStatic && !runDynamic) {
            setError("Please select at least one analysis method.")
            return
        }

        setStatus("hashing")
        setProgress(10)

        try {
            const token = localStorage.getItem("token")
            const config = { headers: { Authorization: `Bearer ${token}` } }

            // 1. Calculate Hash
            const hash = await calculateHash(file)
            setProgress(30)
            setStatus("checking")

            // 2. Check Deduplication
            const checkRes = await axios.post(`${API_URL}/check-hash`, { hash }, config)

            if (checkRes.data.exists) {
                setStatus("dedup")
                setProgress(100)
                setAnalysisId(checkRes.data.analysis_id)
                setTimeout(() => {
                    router.push(`/report/${checkRes.data.analysis_id}`)
                }, 1500)
                return
            }

            // 3. Upload
            setStatus("uploading")
            const formData = new FormData()
            formData.append("file", file)
            // Add Analysis Configuration
            if (runStatic) formData.append("analysis_types", "static")
            if (runDynamic) formData.append("analysis_types", "dynamic")

            const uploadRes = await axios.post(`${API_URL}/upload`, formData, {
                ...config,
                onUploadProgress: (progressEvent) => {
                    const percent = Math.round((progressEvent.loaded * 100) / (progressEvent.total || 1))
                    // Scale upload progress between 30 and 80
                    setProgress(30 + (percent * 0.5))
                }
            })

            setStatus("analyzing")
            setProgress(90)

            // Upload endpoint returns analysis_id immediately or after analysis dependent on impl.
            // My backend impl waits for analysis (synchronous mostly unless Celery).
            // Let's assume synchronous for now as per code.

            if (uploadRes.data.success) {
                setStatus("success")
                setProgress(100)
                setAnalysisId(uploadRes.data.analysis_id)
                setTimeout(() => {
                    router.push(`/report/${uploadRes.data.analysis_id}`)
                }, 1000)
            }

        } catch (err: any) {
            console.error("Upload error", err)
            setError(err.response?.data?.error || "Upload failed")
            setStatus("error")
            setProgress(0)
        }
    }

    return (
        <div className="container max-w-4xl mx-auto py-10 space-y-8">
            <div className="max-w-2xl mx-auto">
                <Card className="bg-card/50 backdrop-blur-sm border-border">
                    <CardHeader>
                        <CardTitle>Scan a File</CardTitle>
                        <CardDescription>
                            Upload a file to check for hidden threats and malware.
                            Max size: 50MB.
                        </CardDescription>
                    </CardHeader>
                    {/* ... (Existing Upload Card Content) ... */}
                    <CardContent className="space-y-6">
                        <div
                            {...getRootProps()}
                            className={`border-2 border-dashed rounded-lg p-12 text-center transition-colors cursor-pointer ${isDragActive ? "border-primary bg-primary/10" : "border-muted-foreground/25 hover:border-primary/50"
                                }`}
                        >
                            <input {...getInputProps()} />
                            <div className="flex flex-col items-center gap-4">
                                <div className="p-4 rounded-full bg-secondary">
                                    <Upload className="h-8 w-8 text-primary" />
                                </div>
                                <div>
                                    <p className="font-medium">Drag & Drop file here</p>
                                    <p className="text-sm text-muted-foreground mt-1">or click to browse</p>
                                </div>
                            </div>
                        </div>

                        {/* Analysis Configuration */}
                        <div className="bg-secondary/30 p-4 rounded-lg space-y-3 border border-border/50">
                            <div className="flex items-center justify-between">
                                <p className="text-sm font-medium">Scan Settings</p>
                                <p className="text-xs text-muted-foreground">
                                    Recommended: Keep both enabled for best results.
                                </p>
                            </div>
                            <div className="flex gap-6">
                                <div className="flex items-center space-x-2">
                                    <Checkbox
                                        id="static"
                                        checked={runStatic}
                                        onChange={(e) => setRunStatic(e.target.checked)}
                                    />
                                    <div className="grid gap-1.5 leading-none">
                                        <Label htmlFor="static" className="text-sm font-medium leading-none peer-disabled:cursor-not-allowed peer-disabled:opacity-70">
                                            Basic Scan (Fast)
                                        </Label>
                                        <p className="text-[0.8rem] text-muted-foreground">
                                            Checks file structure & known signatures
                                        </p>
                                    </div>
                                </div>
                                <div className="flex items-center space-x-2">
                                    <Checkbox
                                        id="dynamic"
                                        checked={runDynamic}
                                        onChange={(e) => setRunDynamic(e.target.checked)}
                                    />
                                    <div className="grid gap-1.5 leading-none">
                                        <Label htmlFor="dynamic" className="text-sm font-medium leading-none peer-disabled:cursor-not-allowed peer-disabled:opacity-70">
                                            Deep Scan (Slower)
                                        </Label>
                                        <p className="text-[0.8rem] text-muted-foreground">
                                            Monitors behavior in a secure sandbox
                                        </p>
                                    </div>
                                </div>
                            </div>
                        </div>

                        {error && (
                            <div className="flex items-center gap-2 text-destructive bg-destructive/10 p-3 rounded-md text-sm">
                                <AlertCircle className="h-4 w-4" />
                                {error}
                            </div>
                        )}

                        {file && (
                            <div className="bg-secondary/50 rounded-lg p-4 space-y-4">
                                <div className="flex items-center justify-between">
                                    <div className="flex items-center gap-3">
                                        <File className="h-8 w-8 text-blue-500" />
                                        <div>
                                            <p className="font-medium">{file.name}</p>
                                            <p className="text-xs text-muted-foreground">{(file.size / 1024 / 1024).toFixed(2)} MB</p>
                                        </div>
                                    </div>
                                    {!status || status === 'idle' ? (
                                        <Button variant="ghost" size="icon" onClick={() => { setFile(null); setError("") }}>
                                            <X className="h-4 w-4" />
                                        </Button>
                                    ) : null}
                                </div>

                                {status && status !== 'idle' && (
                                    <div className="space-y-2">
                                        <div className="flex justify-between text-xs text-muted-foreground">
                                            <span className="capitalize">{status === 'dedup' ? 'Analysis Found (Deduplication)' : status}...</span>
                                            <span>{Math.round(progress)}%</span>
                                        </div>
                                        <Progress value={progress} className="h-2" />
                                    </div>
                                )}

                                {status === 'success' && (
                                    <div className="flex items-center gap-2 text-green-500 text-sm">
                                        <CheckCircle className="h-4 w-4" />
                                        <span>Analysis Complete! Redirecting...</span>
                                    </div>
                                )}

                                {status === 'dedup' && (
                                    <div className="flex items-center gap-2 text-blue-500 text-sm">
                                        <Shield className="h-4 w-4" />
                                        <span>Existing analysis found. Redirecting...</span>
                                    </div>
                                )}
                            </div>
                        )}

                        <Button
                            size="lg"
                            className="w-full"
                            onClick={handleUpload}
                            disabled={!file || (status !== 'idle' && status !== 'error')}
                        >
                            Analyze File
                        </Button>
                    </CardContent>
                </Card>
            </div>
        </div>
    )
}
