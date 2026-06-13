"use client"

import { useState, useEffect } from "react"
import { useRouter } from "next/navigation"
import { Shield, Lock, UserPlus, Activity, Terminal, ChevronRight, Fingerprint } from "lucide-react"
import Link from "next/link"
import { cn } from "@/lib/utils"
import { ThemeToggle } from "@/components/ThemeToggle"

export default function LandingPage() {
  const [bootSequence, setBootSequence] = useState(0) // 0: Boot, 1: Ready
  const router = useRouter()

  useEffect(() => {
    // Simulate a "Boot sequence"
    const timer1 = setTimeout(() => setBootSequence(1), 800)
    const timer2 = setTimeout(() => setBootSequence(2), 2200) // Reveal Interface
    return () => {
      clearTimeout(timer1)
      clearTimeout(timer2)
    }
  }, [])

  return (
    <div className="min-h-screen w-full bg-background text-foreground overflow-hidden relative selection:bg-purple-500/30">
      {/* Theme Toggle */}
      <div className="absolute top-4 right-4 z-50">
        <ThemeToggle />
      </div>

      {/* --- GLOBAL STYLES FOR ANIMATION --- */}
      <style jsx global>{`
            @keyframes scanline {
                0% { transform: translateY(-100%); opacity: 0; }
                50% { opacity: 1; }
                100% { transform: translateY(100vh); opacity: 0; }
            }
            .scanline::before {
                content: " ";
                display: block;
                position: absolute;
                top: 0;
                left: 0;
                bottom: 0;
                right: 0;
                background: linear-gradient(to bottom, transparent 50%, rgba(124, 58, 237, 0.1) 51%, transparent 51%);
                background-size: 100% 4px;
                animation: scanline 8s linear infinite;
                z-index: 10;
                pointer-events: none;
            }
            @keyframes pulse-glow {
                0%, 100% { box-shadow: 0 0 20px -5px rgba(124, 58, 237, 0.5); border-color: rgba(124, 58, 237, 0.5); }
                50% { box-shadow: 0 0 30px 0px rgba(124, 58, 237, 0.8); border-color: rgba(124, 58, 237, 1); }
            }
        `}</style>

      {/* --- BACKGROUND FX --- */}
      <div className="absolute inset-0 bg-[url('https://grainy-gradients.vercel.app/noise.svg')] opacity-20 pointer-events-none"></div>
      <div className="absolute inset-0 bg-gradient-to-b from-background via-primary/5 to-background opacity-90"></div>

      {/* Decorative Circles */}
      <div className="absolute top-[-10%] right-[-10%] w-[50vh] h-[50vh] rounded-full bg-purple-600/10 blur-[100px] animate-pulse"></div>
      <div className="absolute bottom-[-10%] left-[-10%] w-[50vh] h-[50vh] rounded-full bg-blue-600/10 blur-[100px] animate-pulse delay-1000"></div>

      {/* --- MAIN CONTENT --- */}
      <div className="relative z-20 flex flex-col items-center justify-center min-h-screen p-6">

        {/* 1. HERO LOGO SECTION */}
        <div className={cn(
          "transition-all duration-1000 ease-out flex flex-col items-center",
          bootSequence >= 1 ? "opacity-100 translate-y-0" : "opacity-0 translate-y-10"
        )}>
          <div className="relative mb-8 group">
            <div className="absolute -inset-1 bg-gradient-to-r from-purple-600 to-blue-600 rounded-full blur opacity-25 group-hover:opacity-75 transition duration-1000 group-hover:duration-200"></div>
            <div className="relative bg-background ring-1 ring-border rounded-full p-6 shadow-2xl">
              <Shield className="h-20 w-20 text-purple-500 animate-[pulse_3s_ease-in-out_infinite]" />
            </div>
          </div>

          <h1 className="text-5xl md:text-7xl font-black tracking-tighter bg-clip-text text-transparent bg-gradient-to-r from-foreground via-primary to-muted-foreground mb-4 text-center">
            DeepGuard
          </h1>

          <div className="flex items-center gap-3 text-purple-300/80 font-mono text-sm tracking-widest border border-purple-500/20 px-4 py-1.5 rounded-full bg-purple-950/20 backdrop-blur-sm">
            <Activity className="h-3 w-3 animate-bounce" />
            <span>SYSTEM STATUS: <span className="text-green-400 font-bold">ONLINE</span></span>
          </div>
        </div>

        {/* 2. AUTHENTICATION CARDS */}
        <div className={cn(
          "grid md:grid-cols-2 gap-6 mt-16 w-full max-w-4xl transition-all duration-1000 delay-500",
          bootSequence >= 2 ? "opacity-100 translate-y-0 scale-100" : "opacity-0 translate-y-10 scale-95"
        )}>

          {/* LOGIN CARD */}
          <Link href="/login" className="group relative">
            <div className="absolute -inset-0.5 bg-gradient-to-r from-pink-600 to-purple-600 rounded-2xl blur opacity-20 group-hover:opacity-100 transition duration-500"></div>
            <div className="relative h-full flex flex-col items-start p-8 rounded-2xl bg-card border border-border hover:bg-muted transition-colors">
              <div className="mb-4 p-3 bg-purple-500/10 rounded-xl text-purple-600 dark:text-purple-400 group-hover:text-purple-500 transition-colors">
                <Fingerprint className="h-8 w-8" />
              </div>
              <h2 className="text-2xl font-bold text-card-foreground mb-2 flex items-center gap-2">
                Sign In
                <ChevronRight className="h-4 w-4 opacity-0 -ml-2 group-hover:opacity-100 group-hover:ml-0 transition-all text-purple-500" />
              </h2>
              <p className="text-muted-foreground text-sm leading-relaxed mb-8">
                Already have an account? Log in to access your dashboard and analyze files.
              </p>
              <div className="mt-auto flex items-center gap-2 text-xs font-mono text-purple-400/60 uppercase tracking-widest">
                <Lock className="h-3 w-3" /> Secure Login
              </div>
            </div>
          </Link>

          {/* SIGNUP CARD */}
          <Link href="/signup" className="group relative">
            <div className="absolute -inset-0.5 bg-gradient-to-r from-cyan-500 to-blue-500 rounded-2xl blur opacity-20 group-hover:opacity-100 transition duration-500"></div>
            <div className="relative h-full flex flex-col items-start p-8 rounded-2xl bg-card border border-border hover:bg-muted transition-colors">
              <div className="mb-4 p-3 bg-blue-500/10 rounded-xl text-blue-600 dark:text-blue-400 group-hover:text-blue-500 transition-colors">
                <UserPlus className="h-8 w-8" />
              </div>
              <h2 className="text-2xl font-bold text-card-foreground mb-2 flex items-center gap-2">
                Sign Up
                <ChevronRight className="h-4 w-4 opacity-0 -ml-2 group-hover:opacity-100 group-hover:ml-0 transition-all text-blue-500" />
              </h2>
              <p className="text-muted-foreground text-sm leading-relaxed mb-8">
                New here? Create a free account to start scanning files for viruses and malware.
              </p>
              <div className="mt-auto flex items-center gap-2 text-xs font-mono text-blue-400/60 uppercase tracking-widest">
                <Terminal className="h-3 w-3" /> Create Account
              </div>
            </div>
          </Link>

        </div>

        {/* FOOTER */}
        <div className={cn(
          "mt-20 text-slate-500 text-xs font-mono transition-opacity duration-1000 delay-1000",
          bootSequence >= 2 ? "opacity-100" : "opacity-0"
        )}>
          DEEPGUARD v2.0.4 • SECURE ENVIRONMENT • ENCRYPTED
        </div>

      </div>
    </div>
  )
}
