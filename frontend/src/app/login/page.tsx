"use client"

import { useState } from "react"
import { useRouter } from "next/navigation"
import Link from "next/link"
import axios from "axios"
import { Shield, Lock, User, AlertCircle } from "lucide-react"
import { Button } from "@/components/ui/button"
import { ThemeToggle } from "@/components/ThemeToggle"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Card, CardContent, CardDescription, CardHeader, CardTitle, CardFooter } from "@/components/ui/card"

export default function LoginPage() {
    const router = useRouter()
    const [loading, setLoading] = useState(false)
    const [error, setError] = useState("")
    const [formData, setFormData] = useState({
        username: "",
        password: "",
        remember_me: false
    })

    // Determine API URL - in dev it might be localhost:5000, need proxy or full URL
    // Ideally configure next.config.ts for redirects/rewrites or use env var
    const API_URL = "http://127.0.0.1:5000/api"

    const handleLogin = async (e: React.FormEvent) => {
        e.preventDefault()
        setLoading(true)
        setError("")

        try {
            console.log("Attempting login to:", `${API_URL}/auth/login`);
            const response = await axios.post(`${API_URL}/auth/login`, {
                username: formData.username,
                password: formData.password
            })
            console.log("Login response:", response.status, response.data);

            const { token, user } = response.data

            if (!token || !user) {
                throw new Error("Missing token or user data in response");
            }

            // Store token
            localStorage.setItem("token", token)
            localStorage.setItem("user", JSON.stringify(user))
            console.log("Token stored, redirecting...");

            // Redirect based on role
            // Use window.location as fallback if router fails
            if (user.role === "Administrator") {
                router.push("/admin")
            } else {
                router.push("/dashboard")
            }

        } catch (err: any) {
            console.error("Login failed detailed:", err)
            setError(err.response?.data?.error || err.message || "Invalid credentials or server error")
        } finally {
            setLoading(false)
        }
    }

    return (
        <div className="min-h-screen flex items-center justify-center bg-background p-4 animate-in fade-in duration-500 relative">
            <div className="absolute top-4 right-4 z-50">
                <ThemeToggle />
            </div>
            <div className="w-full max-w-md space-y-8">
                <div className="flex flex-col items-center space-y-2 text-primary mb-4">
                    <Shield className="h-16 w-16 text-primary drop-shadow-md" />
                    <span className="text-4xl font-extrabold tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-primary to-blue-600">
                        DeepGuard
                    </span>
                </div>
                <p className="text-lg text-muted-foreground font-medium mb-6">Vulnerability Detection Tool</p>

                <Card className="border-border/50 bg-card/50 backdrop-blur-xl">
                    <CardHeader>
                        <CardTitle>Welcome Back</CardTitle>
                        <CardDescription>Enter your credentials to access the secure dashboard</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <form onSubmit={handleLogin} className="space-y-4">
                            {error && (
                                <div className="flex items-center space-x-2 p-3 rounded-md bg-destructive/10 text-destructive text-sm">
                                    <AlertCircle className="h-4 w-4" />
                                    <span>{error}</span>
                                </div>
                            )}

                            <div className="space-y-2">
                                <Label htmlFor="username">Username or Email</Label>
                                <div className="relative">
                                    <User className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
                                    <Input
                                        id="username"
                                        placeholder="analyst"
                                        className="pl-9"
                                        value={formData.username}
                                        onChange={(e) => setFormData({ ...formData, username: e.target.value })}
                                        required
                                    />
                                </div>
                            </div>

                            <div className="space-y-2">
                                <div className="flex items-center justify-between">
                                    <Label htmlFor="password">Password</Label>
                                </div>
                                <div className="relative">
                                    <Lock className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
                                    <Input
                                        id="password"
                                        type="password"
                                        placeholder="••••••••"
                                        className="pl-9"
                                        value={formData.password}
                                        onChange={(e) => setFormData({ ...formData, password: e.target.value })}
                                        required
                                    />
                                </div>
                            </div>

                            <Button type="submit" className="w-full" disabled={loading}>
                                {loading ? "Authenticating..." : "Sign In"}
                            </Button>
                        </form>
                    </CardContent>
                    <CardFooter className="justify-center">
                        <p className="text-sm text-muted-foreground">
                            Don't have an account? <Link href="/signup" className="text-primary hover:underline">Contact Admin</Link>
                        </p>
                    </CardFooter>
                </Card>
            </div>
        </div >
    )
}
