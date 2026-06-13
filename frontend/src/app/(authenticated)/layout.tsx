"use client"

import { useState, useEffect } from "react"
import Link from "next/link"
import { usePathname, useRouter } from "next/navigation"
import { Shield, LayoutDashboard, History, FileText, Settings, LogOut, Lock, Upload, Menu } from "lucide-react"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"
import { ThemeToggle } from "@/components/ThemeToggle"

export default function AuthenticatedLayout({
    children,
}: {
    children: React.ReactNode
}) {
    const pathname = usePathname()
    const router = useRouter()
    const [user, setUser] = useState<any>(null)

    useEffect(() => {
        // Check auth
        const token = localStorage.getItem("token")
        if (!token) {
            router.push("/login")
            return
        }

        const userData = localStorage.getItem("user")
        if (userData) {
            setUser(JSON.parse(userData))
        }
    }, [router])

    const handleLogout = () => {
        localStorage.removeItem("token")
        localStorage.removeItem("user")
        router.push("/login")
    }

    if (!user) return null

    const navItems = [
        { name: "Dashboard", href: "/dashboard", icon: LayoutDashboard },
        { name: "New Scan", href: "/upload", icon: Upload },
        { name: "Past Scans", href: "/history", icon: History },
        { name: "Reports", href: "/report", icon: FileText },
    ]

    if (user.role === "Administrator") {
        navItems.push({ name: "Admin Console", href: "/admin", icon: Lock })
    }

    return (
        <div className="flex min-h-screen flex-col bg-background">
            {/* Top Navigation Bar - Polished for Warm Theme */}
            <header className="sticky top-0 z-50 w-full border-b border-border/40 bg-background/80 backdrop-blur-md shadow-sm">
                <div className="w-full max-w-7xl mx-auto container flex h-16 items-center justify-between px-4 sm:px-6 lg:px-8">
                    <div className="flex items-center gap-8">
                        <Link href="/dashboard" className="flex items-center space-x-2 font-bold text-xl text-primary hover:opacity-90 transition-opacity">
                            <Shield className="h-7 w-7" />
                            <span className="tracking-tight text-foreground/90">DeepGuard</span>
                        </Link>

                        <nav className="hidden md:flex items-center space-x-1">
                            {navItems.map((item, index) => (
                                <Link
                                    key={index}
                                    href={item.href}
                                    className={cn(
                                        "px-4 py-2 rounded-md text-sm font-medium transition-all duration-200 flex items-center gap-2",
                                        pathname === item.href || pathname.startsWith(item.href + "/")
                                            ? "bg-primary/10 text-primary font-semibold"
                                            : "text-muted-foreground hover:bg-muted hover:text-foreground"
                                    )}
                                >
                                    <item.icon className="h-4 w-4" />
                                    {item.name}
                                </Link>
                            ))}
                        </nav>
                    </div>

                    {/* Mobile Menu Placeholder */}
                    <div className="flex flex-1 items-center justify-between space-x-2 md:justify-end">
                        <div className="md:hidden">
                            {/* Mobile menu to be implemented later */}
                            <div className="flex items-center gap-2 font-bold text-primary">
                                <Shield className="h-5 w-5" />
                                DeepGuard
                            </div>
                        </div>

                        {/* User Profile & Logout - Right Side */}
                        <div className="flex items-center gap-4">
                            <ThemeToggle />
                            <div className="hidden md:flex flex-col items-end">
                                <span className="text-sm font-medium">{user.username}</span>
                                <span className="text-[10px] text-muted-foreground uppercase tracking-wider">{user.role}</span>
                            </div>
                            <Button variant="ghost" size="icon" onClick={handleLogout} title="Logout">
                                <LogOut className="h-5 w-5" />
                            </Button>
                        </div>
                    </div>
                </div>
            </header>

            {/* Main Content */}
            <main className="flex-1 w-full max-w-7xl mx-auto container py-8 px-4 sm:px-6 lg:px-8">
                {children}
            </main>
        </div>
    )
}
