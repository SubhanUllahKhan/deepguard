"use client"

import { useState, useEffect } from "react"
import Link from "next/link"
import { usePathname, useRouter } from "next/navigation"
import { Shield, LayoutDashboard, History, FileText, Settings, LogOut, Lock } from "lucide-react"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

export default function AdminLayout({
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
            const u = JSON.parse(userData)
            if (u.role !== "Administrator") {
                router.push("/dashboard") // Access Denied
                return
            }
            setUser(u)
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
        { name: "History", href: "/history", icon: History },
        { name: "Detailed Reports", href: "/reports", icon: FileText },
        { name: "Admin Console", href: "/admin", icon: Lock },
    ]

    return (
        <div className="flex min-h-screen bg-background">
            {/* Sidebar */}
            <div className="hidden border-r bg-card md:block md:w-64">
                <div className="flex h-full flex-col">
                    <div className="flex h-16 items-center px-6 border-b">
                        <Link href="/dashboard" className="flex items-center gap-2 font-bold text-xl text-primary">
                            <Shield className="h-6 w-6" />
                            <span>DeepGuard</span>
                        </Link>
                    </div>
                    <div className="flex-1 overflow-auto py-4">
                        <nav className="grid items-start px-4 text-sm font-medium gap-2">
                            {navItems.map((item, index) => (
                                <Link
                                    key={index}
                                    href={item.href}
                                    className={cn(
                                        "flex items-center gap-3 rounded-lg px-3 py-2 transition-all hover:text-primary",
                                        pathname === item.href || pathname.startsWith(item.href + "/")
                                            ? "bg-muted text-primary"
                                            : "text-muted-foreground"
                                    )}
                                >
                                    <item.icon className="h-4 w-4" />
                                    {item.name}
                                </Link>
                            ))}
                        </nav>
                    </div>
                    <div className="border-t p-4">
                        <div className="flex items-center gap-3 px-3 py-2 mb-2">
                            <div className="h-8 w-8 rounded-full bg-primary/20 flex items-center justify-center">
                                <span className="font-bold text-xs">{user.username.substring(0, 2).toUpperCase()}</span>
                            </div>
                            <div className="flex flex-col">
                                <span className="text-sm font-medium">{user.username}</span>
                                <span className="text-xs text-muted-foreground">{user.role}</span>
                            </div>
                        </div>
                        <Button variant="outline" className="w-full justify-start gap-2" onClick={handleLogout}>
                            <LogOut className="h-4 w-4" />
                            Logout
                        </Button>
                    </div>
                </div>
            </div>

            {/* Main Content */}
            <div className="flex flex-1 flex-col overflow-hidden">
                <main className="flex-1 overflow-y-auto p-6 md:p-8">
                    {children}
                </main>
            </div>
        </div>
    )
}
