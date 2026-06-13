"use client"

import { useState, useRef, useEffect } from "react"
import { Send, Bot, X, Sparkles, User, Loader2, StopCircle, Trash2 } from "lucide-react"
import { Button } from "./ui/button"
import { cn } from "@/lib/utils"

interface ChatMessage {
  role: "user" | "assistant" | "system"
  content: string
}

interface ChatbotPanelProps {
  isOpen: boolean
  onClose: () => void
  analysisId: string
  fileName: string
}

export function ChatbotPanel({ isOpen, onClose, analysisId, fileName }: ChatbotPanelProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      role: "assistant",
      content: `Hello! I am DeepGuard AI. I have fully read the analysis report for **${fileName}**. What would you like to know about its behavior or capabilities?`
    }
  ])
  const [input, setInput] = useState("")
  const [isTyping, setIsTyping] = useState(false)
  const [error, setError] = useState("")
  const scrollRef = useRef<HTMLDivElement>(null)
  const abortControllerRef = useRef<AbortController | null>(null)

  const QUICK_ACTIONS = [
    "Summarize this report",
    "What makes this dangerous?",
    "Explain network activity",
    "Any false positives?"
  ]

  // Auto-scroll to bottom of chat
  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight
    }
  }, [messages, isTyping])

  const handleClearChat = () => {
    setMessages([{
      role: "assistant",
      content: `Hello! I am DeepGuard AI. I have fully read the analysis report for **${fileName}**. What would you like to know about its behavior or capabilities?`
    }])
    setError("")
    setInput("")
  }

  const handleSendMessage = async (textOverride?: string) => {
    const textToSend = typeof textOverride === 'string' ? textOverride : input
    if (!textToSend.trim() || isTyping) return

    const userMessage: ChatMessage = { role: "user", content: textToSend }
    setMessages((prev) => [...prev, userMessage])
    if (!textOverride) {
      setInput("")
    }
    setIsTyping(true)
    setError("")

    abortControllerRef.current = new AbortController()

    // Add empty assistant message for streaming
    setMessages((prev) => [...prev, { role: "assistant", content: "" }])

    try {
      const token = localStorage.getItem("token")
      const response = await fetch(`http://127.0.0.1:5000/api/chat/${analysisId}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          message: userMessage.content,
          history: messages.slice(1, -1), // Don't send the initial greeting
        }),
        signal: abortControllerRef.current.signal,
      })

      if (!response.ok) {
        throw new Error("Failed to connect to AI service. Ensure Ollama is running.")
      }

      if (!response.body) throw new Error("No response body")

      const reader = response.body.getReader()
      const decoder = new TextDecoder()
      let done = false

      while (!done) {
        const { value, done: doneReading } = await reader.read()
        done = doneReading
        
        if (value) {
          const chunkText = decoder.decode(value, { stream: true })
          const lines = chunkText.split('\n').filter(line => line.trim() !== '')
          
          for (const line of lines) {
            try {
              const data = JSON.parse(line)
              
              if (data.error) {
                setError(data.error)
                // Remove the empty assistant message since it errored
                setMessages((prev) => prev.slice(0, -1))
                break
              }
              
              if (data.chunk) {
                setMessages((prev) => {
                  const newMessages = [...prev]
                  const lastIndex = newMessages.length - 1
                  newMessages[lastIndex] = {
                    ...newMessages[lastIndex],
                    content: newMessages[lastIndex].content + data.chunk,
                  }
                  return newMessages
                })
              }
            } catch (e) {
              console.error("Error parsing JSON chunk:", e, "Line:", line)
            }
          }
        }
      }
    } catch (err: any) {
      if (err.name === 'AbortError') {
        // User aborted the fetch, just stop.
        console.log("Chat generation stopped by user.")
      } else {
        console.error("Chat error:", err)
        setError(err.message || "Failed to communicate with AI.")
        setMessages((prev) => prev.slice(0, -1)) // Remove the empty placeholder
      }
    } finally {
      setIsTyping(false)
      abortControllerRef.current = null
    }
  }

  const handleStop = () => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort()
    }
  }

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault()
      handleSendMessage()
    }
  }

  // Formatting helper for simple markdown
  const formatText = (text: string) => {
    const splitLines = text.split(/<br\s*\/?>|\\n|\n/i)
    
    return splitLines.map((line, i) => {
      let isListItem = false
      let lineText = line
      
      const listMatch = line.match(/^(\s*[-*]|\d+\.)\s+(.*)/)
      if (listMatch) {
        isListItem = true
        lineText = listMatch[2]
      }
      
      const content = lineText.split(/(\*\*.*?\*\*|\*.*?\*)/).map((part, j) => {
        if (part.startsWith('**') && part.endsWith('**')) {
          return <strong key={j} className="text-foreground">{part.slice(2, -2)}</strong>
        }
        if (part.startsWith('*') && part.endsWith('*')) {
          return <em key={j} className="text-foreground italic">{part.slice(1, -1)}</em>
        }
        return part
      })
      
      if (isListItem) {
        return (
          <div key={i} className="flex gap-2 mt-1 mb-1 ml-2">
            <span className="text-primary font-bold">•</span>
            <span>{content}</span>
          </div>
        )
      }
      
      return (
        <span key={i}>
          {content}
          {i < splitLines.length - 1 && <br />}
        </span>
      )
    })
  }

  return (
    <>
      {/* Backdrop */}
      {isOpen && (
        <div 
          className="fixed inset-0 bg-background/50 backdrop-blur-sm z-40 transition-opacity"
          onClick={onClose}
        />
      )}

      {/* Slide-out Panel */}
      <div
        className={cn(
          "fixed top-0 right-0 h-full w-full sm:w-[500px] bg-card border-l shadow-2xl z-50 transform transition-transform duration-300 ease-in-out flex flex-col",
          isOpen ? "translate-x-0" : "translate-x-full"
        )}
      >
        {/* Header */}
        <div className="flex items-center justify-between p-4 border-b bg-muted/30">
          <div className="flex items-center gap-3">
            <div className="bg-primary/20 p-2 rounded-full border border-primary/30 shadow-[0_0_10px_rgba(var(--primary),0.3)]">
              <Sparkles className="h-5 w-5 text-primary" />
            </div>
            <div>
              <h3 className="font-bold text-lg bg-clip-text text-transparent bg-gradient-to-r from-primary to-indigo-400">DeepGuard AI</h3>
              <p className="text-xs text-muted-foreground">Powered by Phi-3 RAG</p>
            </div>
          </div>
          <div className="flex items-center gap-1">
            <Button variant="ghost" size="icon" onClick={handleClearChat} className="rounded-full hover:bg-red-500/10 hover:text-red-500 text-muted-foreground mr-1" title="Clear Conversation">
              <Trash2 className="h-4 w-4" />
            </Button>
            <Button variant="ghost" size="icon" onClick={onClose} className="rounded-full hover:bg-muted">
              <X className="h-5 w-5" />
            </Button>
          </div>
        </div>

        {/* Chat History */}
        <div 
          ref={scrollRef}
          className="flex-1 overflow-y-auto p-4 space-y-6 bg-gradient-to-b from-transparent to-muted/10 scroll-smooth"
        >
          {messages.map((msg, idx) => (
            <div 
              key={idx} 
              className={cn(
                "flex gap-3 max-w-[85%]", // Constrain width so it looks like bubbles
                msg.role === "user" ? "ml-auto flex-row-reverse" : "mr-auto"
              )}
            >
              <div className={cn(
                "shrink-0 h-8 w-8 rounded-full flex items-center justify-center shadow-sm",
                msg.role === "user" ? "bg-indigo-500 text-white" : "bg-primary text-primary-foreground"
              )}>
                {msg.role === "user" ? <User className="h-4 w-4" /> : <Bot className="h-4 w-4" />}
              </div>
              
              <div className={cn(
                "p-3 rounded-2xl text-sm leading-relaxed",
                msg.role === "user" 
                  ? "bg-indigo-500/10 border border-indigo-500/20 text-foreground rounded-tr-sm" 
                  : "bg-muted border border-border text-foreground rounded-tl-sm shadow-sm"
              )}>
                {formatText(msg.content)}
                {/* Blinking cursor for streaming effect */}
                {isTyping && idx === messages.length - 1 && msg.role === "assistant" && (
                  <span className="inline-block w-1.5 h-4 ml-1 bg-primary animate-pulse align-middle" />
                )}
              </div>
            </div>
          ))}

          {error && (
            <div className="p-3 mx-4 text-xs font-bold text-red-500 bg-red-500/10 border border-red-500/20 rounded-lg text-center">
              {error}
            </div>
          )}
        </div>

        {/* Input Area */}
        <div className="p-4 border-t bg-card flex flex-col gap-3">
          {/* Quick Actions */}
          {messages.length === 1 && !isTyping && (
            <div className="flex flex-wrap gap-2 mb-1">
              {QUICK_ACTIONS.map((action, idx) => (
                <button
                  key={idx}
                  onClick={() => handleSendMessage(action)}
                  className="text-xs bg-muted hover:bg-primary/10 hover:text-primary text-muted-foreground px-3 py-1.5 rounded-full border border-border hover:border-primary/30 transition-colors text-left"
                >
                  {action}
                </button>
              ))}
            </div>
          )}

          <div className="relative flex items-center">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask me anything about this virus..."
              className="w-full bg-muted/50 border border-border rounded-full pl-4 pr-12 py-3 text-sm focus:outline-none focus:ring-2 focus:ring-primary/50 transition-all"
              disabled={isTyping}
            />
            {isTyping ? (
              <Button 
                size="icon" 
                onClick={handleStop}
                className="absolute right-1.5 h-9 w-9 rounded-full bg-red-500 text-white hover:bg-red-600 shadow-sm"
                title="Stop AI Generation"
              >
                <StopCircle className="h-4 w-4" />
              </Button>
            ) : (
              <Button 
                size="icon" 
                onClick={() => handleSendMessage()}
                disabled={!input.trim()}
                className="absolute right-1.5 h-9 w-9 rounded-full bg-primary text-white hover:bg-primary/90 shadow-sm"
              >
                <Send className="h-4 w-4 -ml-0.5 mt-0.5" />
              </Button>
            )}
          </div>
          <div className="text-center mt-2 px-2">
            <span className="text-[10px] text-muted-foreground">AI can make mistakes. Verify critical actions before proceeding.</span>
          </div>
        </div>
      </div>
    </>
  )
}
