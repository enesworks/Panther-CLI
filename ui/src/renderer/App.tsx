import { useState, useEffect, useCallback, useRef } from 'react';
import { Power, X, Settings, Moon, Sun, Globe, Sliders, Timer, Play } from 'lucide-react';
import logoImg from './logo.png';
import { FlagTR, FlagGB, FlagRU, FlagCN, FlagSA, FlagES } from './components/Flags';

// Locales
import tr from './locales/tr.json';
import en from './locales/en.json';
import ru from './locales/ru.json';
import zh from './locales/zh.json';
import ar from './locales/ar.json';
import es from './locales/es.json';

type Lang = 'tr' | 'en' | 'ru' | 'zh' | 'ar' | 'es';

const locales: Record<Lang, typeof tr> = {
  tr,
  en,
  ru,
  zh,
  ar,
  es,
};

const languages: { code: Lang; label: string; Flag: (props: { className?: string }) => JSX.Element }[] = [
  { code: 'tr', label: 'Türkçe', Flag: FlagTR },
  { code: 'en', label: 'English', Flag: FlagGB },
  { code: 'ru', label: 'Русский', Flag: FlagRU },
  { code: 'zh', label: '中文', Flag: FlagCN },
  { code: 'ar', label: 'العربية', Flag: FlagSA },
  { code: 'es', label: 'Español', Flag: FlagES },
];

interface StatusData {
  running: boolean;
  version: string;
  uptime_sec: number;
  stats?: {
    is_running: boolean;
  };
}


export default function App() {
  const [status, setStatus] = useState<StatusData | null>(null);
  const [loading, setLoading] = useState(false);
  const [startFailed, setStartFailed] = useState(false);
  const [showSettings, setShowSettings] = useState(false);
  const [settingsTab, setSettingsTab] = useState<'features' | 'lang'>('features');
  
  // Language State
  const [lang, setLang] = useState<Lang>(() => {
    const saved = localStorage.getItem('panter_lang') as Lang;
    return saved && locales[saved] ? saved : 'tr';
  });

  const t = (key: keyof typeof tr): string => {
    return locales[lang]?.[key] || tr[key] || '';
  };

  const handleLangChange = (newLang: Lang) => {
    setLang(newLang);
    localStorage.setItem('panter_lang', newLang);
    if (window.panter && typeof (window.panter as any).saveSettings === 'function') {
      (window.panter as any).saveSettings({ lang: newLang });
    }
  };

  // Theme State ('dark' | 'light')
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    return (localStorage.getItem('panter_theme') as 'dark' | 'light') || 'dark';
  });

  const isDark = theme === 'dark';

  const handleThemeChange = (newTheme: 'dark' | 'light') => {
    setTheme(newTheme);
    localStorage.setItem('panter_theme', newTheme);
    if (window.panter && typeof (window.panter as any).saveSettings === 'function') {
      (window.panter as any).saveSettings({ theme: newTheme });
    }
  };

  // Windows Startup State
  const [autoStart, setAutoStart] = useState(false);
  const [smartMode, setSmartMode] = useState(true);

  // Manual Auto-stop timer state: user enters a number + selects unit (sec, min, hour, day)
  const [autoStopVal, setAutoStopVal] = useState<string>(() => {
    return localStorage.getItem('panter_auto_stop_val') || '';
  });

  const [autoStopUnit, setAutoStopUnit] = useState<'sec' | 'min' | 'hour' | 'day'>(() => {
    const saved = localStorage.getItem('panter_auto_stop_unit');
    return (saved as 'sec' | 'min' | 'hour' | 'day') || 'min';
  });

  const [autoStopRemaining, setAutoStopRemaining] = useState<number | null>(null);
  const targetEndTimeRef = useRef<number | null>(null);

  // Connection duration & usage count
  const [durationSec, setDurationSec] = useState(0);
  const [usageCount, setUsageCount] = useState<number>(() => {
    const saved = localStorage.getItem('panter_usage_count');
    return saved ? parseInt(saved, 10) : 0;
  });

  // Load all persisted settings from disk on initial mount
  useEffect(() => {
    const init = async () => {
      try {
        if (window.panter && typeof (window.panter as any).getSettings === 'function') {
          const s = await (window.panter as any).getSettings();
          if (s) {
            if (s.theme) {
              setTheme(s.theme);
              localStorage.setItem('panter_theme', s.theme);
            }
            if (s.lang) {
              setLang(s.lang);
              localStorage.setItem('panter_lang', s.lang);
            }
            if (s.autoStart !== undefined) {
              setAutoStart(!!s.autoStart);
            }
            if (s.smartMode !== undefined) {
              setSmartMode(!!s.smartMode);
            }
            if (s.autoStopVal !== undefined) {
              setAutoStopVal(s.autoStopVal);
              localStorage.setItem('panter_auto_stop_val', s.autoStopVal);
            }
            if (s.autoStopUnit) {
              setAutoStopUnit(s.autoStopUnit);
              localStorage.setItem('panter_auto_stop_unit', s.autoStopUnit);
            }
            if (s.usageCount !== undefined) {
              setUsageCount(s.usageCount);
              localStorage.setItem('panter_usage_count', s.usageCount.toString());
            }
          }
        }
      } catch (err) {
        console.error('Settings load error:', err);
      }
    };
    init();
  }, []);

  const handleAutoStartToggle = async () => {
    const next = !autoStart;
    setAutoStart(next);
    if (window.panter && typeof (window.panter as any).setAutoStart === 'function') {
      await (window.panter as any).setAutoStart(next);
    }
  };

  const handleSmartModeToggle = async () => {
    const next = !smartMode;
    setSmartMode(next);
    if (window.panter && typeof (window.panter as any).setSmartMode === 'function') {
      await (window.panter as any).setSmartMode(next);
    }
  };

  const getUnitMultiplier = (u: 'sec' | 'min' | 'hour' | 'day') => {
    switch (u) {
      case 'sec': return 1;
      case 'min': return 60;
      case 'hour': return 3600;
      case 'day': return 86400;
      default: return 60;
    }
  };

  const handleAutoStopTimeChange = (newVal: string, newUnit: 'sec' | 'min' | 'hour' | 'day') => {
    const cleaned = newVal.replace(/[^0-9]/g, '').slice(0, 5);
    setAutoStopVal(cleaned);
    setAutoStopUnit(newUnit);
    localStorage.setItem('panter_auto_stop_val', cleaned);
    localStorage.setItem('panter_auto_stop_unit', newUnit);
    if (window.panter && typeof (window.panter as any).saveSettings === 'function') {
      (window.panter as any).saveSettings({ autoStopVal: cleaned, autoStopUnit: newUnit });
    }
  };

  const fetchStatus = useCallback(async () => {
    try {
      const status = await window.panter?.getStatus();
      if (status && status.running !== undefined) {
        setStatus(status);
      }
    } catch {
      // Backend polling
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 1000);
    return () => clearInterval(interval);
  }, [fetchStatus]);

  const isConnected = status?.running || status?.stats?.is_running || false;

  // Smart usage tracking: only count as a valid usage session if connection stays active for >= 15 seconds
  const sessionTimerRef = useRef<NodeJS.Timeout | null>(null);
  const sessionCountedRef = useRef(false);

  useEffect(() => {
    if (isConnected) {
      if (!sessionCountedRef.current && !sessionTimerRef.current) {
        sessionTimerRef.current = setTimeout(() => {
          sessionCountedRef.current = true;
          setUsageCount((prev) => {
            const next = prev + 1;
            localStorage.setItem('panter_usage_count', next.toString());
            if (window.panter && typeof (window.panter as any).saveSettings === 'function') {
              (window.panter as any).saveSettings({ usageCount: next });
            }
            return next;
          });
        }, 15000);
      }
    } else {
      if (sessionTimerRef.current) {
        clearTimeout(sessionTimerRef.current);
        sessionTimerRef.current = null;
      }
      sessionCountedRef.current = false;
    }

    return () => {
      if (sessionTimerRef.current) {
        clearTimeout(sessionTimerRef.current);
        sessionTimerRef.current = null;
      }
    };
  }, [isConnected]);

  // Duration timer
  useEffect(() => {
    let timer: any = null;
    if (isConnected) {
      timer = setInterval(() => {
        setDurationSec((prev) => prev + 1);
      }, 1000);
    } else {
      setDurationSec(0);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
  }, [isConnected]);

  const formatDuration = (totalSeconds: number) => {
    const hrs = Math.floor(totalSeconds / 3600);
    const mins = Math.floor((totalSeconds % 3600) / 60);
    const secs = totalSeconds % 60;
    const pad = (n: number) => n.toString().padStart(2, '0');
    if (hrs > 0) {
      return `${pad(hrs)}:${pad(mins)}:${pad(secs)}`;
    }
    return `${pad(mins)}:${pad(secs)}`;
  };

  const formatAutoStopRemaining = (totalSec: number) => {
    if (totalSec <= 0) return '00:00';
    const days = Math.floor(totalSec / 86400);
    const remAfterDays = totalSec % 86400;
    const hrs = Math.floor(remAfterDays / 3600);
    const mins = Math.floor((remAfterDays % 3600) / 60);
    const secs = remAfterDays % 60;
    const pad = (n: number) => n.toString().padStart(2, '0');
    if (days > 0) {
      return `${days}d ${pad(hrs)}:${pad(mins)}:${pad(secs)}`;
    }
    if (hrs > 0) {
      return `${pad(hrs)}:${pad(mins)}:${pad(secs)}`;
    }
    return `${pad(mins)}:${pad(secs)}`;
  };

  const toggleService = async (options?: { keepTimer?: boolean } | unknown) => {
    const keepTimer = !!(options && typeof options === 'object' && 'keepTimer' in options && (options as any).keepTimer);
    if (!keepTimer) {
      targetEndTimeRef.current = null;
      setAutoStopRemaining(null);
    }

    setLoading(true);
    try {
      if (isConnected) {
        await window.panter?.stopService();
        setStartFailed(false);
      } else {
        const res = (await window.panter?.startService()) as { success?: boolean } | undefined;
        setStartFailed(res?.success === false);
      }
      await fetchStatus();
    } catch (err) {
      console.error('Toggle error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleStartTimerAndGoHome = async () => {
    const num = parseInt(autoStopVal, 10);
    if (!isNaN(num) && num > 0) {
      const mult = getUnitMultiplier(autoStopUnit);
      targetEndTimeRef.current = Date.now() + num * mult * 1000;
      setAutoStopRemaining(num * mult);
    } else {
      targetEndTimeRef.current = null;
      setAutoStopRemaining(null);
    }

    if (!isConnected) {
      await toggleService({ keepTimer: true });
    }
    setShowSettings(false);
  };

  // When connection drops, clear any pending auto-stop timers
  useEffect(() => {
    if (!isConnected) {
      targetEndTimeRef.current = null;
      setAutoStopRemaining(null);
    }
  }, [isConnected]);

  // Auto-stop countdown ticker and disconnect trigger
  useEffect(() => {
    if (!isConnected) {
      setAutoStopRemaining(null);
      return;
    }

    const timer = setInterval(() => {
      if (targetEndTimeRef.current) {
        const diffMs = targetEndTimeRef.current - Date.now();
        const remainingSec = Math.max(0, Math.ceil(diffMs / 1000));
        setAutoStopRemaining(remainingSec);
        if (remainingSec <= 0) {
          targetEndTimeRef.current = null;
          setAutoStopRemaining(null);
          toggleService();
        }
      } else {
        setAutoStopRemaining(null);
      }
    }, 1000);

    return () => clearInterval(timer);
  }, [isConnected]);

  const handleClose = () => {
    if (window.panter && typeof window.panter.hideWindow === 'function') {
      window.panter.hideWindow();
    } else {
      window.close();
    }
  };

  return (
    <div 
      style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
      className={`w-[320px] h-[480px] shadow-2xl flex flex-col justify-between p-5 select-none relative font-sans overflow-hidden transition-colors duration-300 cursor-default ${
        isDark 
          ? 'bg-[#000000] text-[#FFFFFF] border border-[#1f242e]' 
          : 'bg-[#FFFFFF] text-[#111827] border border-[#E5E7EB]'
      }`}
    >
      
      {/* Top Header (Draggable) */}
      <div 
        style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
        className={`flex items-center justify-between pb-3 border-b transition-colors duration-300 select-none ${
          isDark ? 'border-[#181d26]' : 'border-[#E5E7EB]'
        }`}
      >
        <div 
          style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
          className="flex items-center space-x-3 cursor-grab active:cursor-grabbing"
        >
          <img 
            src={logoImg} 
            alt="Panter Logo" 
            className="h-10 w-auto max-w-[54px] object-contain drop-shadow select-none"
          />
          <h1 className={`font-black text-sm tracking-wider uppercase leading-none select-none ${
            isDark ? 'text-[#FFFFFF]' : 'text-[#111827]'
          }`}>
            {t('appTitle')}
          </h1>
        </div>

        <div 
          style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
          className="flex items-center space-x-1.5 pointer-events-auto"
        >
          {/* Settings Button (Left of Close button) */}
          <button 
            style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
            onClick={() => setShowSettings(!showSettings)}
            className={`p-1.5 rounded-lg transition-all cursor-pointer border ${
              isDark 
                ? (showSettings ? 'bg-[#1f2633] border-[#3b82f6] text-[#FFFFFF]' : 'hover:bg-[#1f242e] bg-[#111620] border-[#262d3a] text-[#FFFFFF]')
                : (showSettings ? 'bg-[#E5E7EB] border-[#D1D5DB] text-[#111827]' : 'hover:bg-[#F3F4F6] bg-[#F9FAFB] border-[#E5E7EB] text-[#111827]')
            }`}
            title={t('settings')}
          >
            <Settings className="w-4 h-4" />
          </button>

          {/* Close Button */}
          <button 
            style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
            onClick={handleClose}
            className={`p-1.5 rounded-lg transition-all cursor-pointer border ${
              isDark 
                ? 'hover:bg-[#1f242e] bg-[#111620] border-[#262d3a] text-[#FFFFFF]' 
                : 'hover:bg-[#F3F4F6] bg-[#F9FAFB] border-[#E5E7EB] text-[#111827]'
            }`}
            title="Kapat"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Center 1-Click Power Area (Background Draggable) */}
      <div 
        style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
        className="flex flex-col items-center justify-center my-auto space-y-6 cursor-grab active:cursor-grabbing"
      >
        
        {/* Status Pill: BAGLI / BAGLI DEGIL */}
        <div 
          style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
          className={`px-3.5 py-1 rounded-full border flex items-center space-x-1.5 transition-all duration-300 max-w-[240px] cursor-default ${
            isConnected 
              ? (isDark ? 'bg-[#10b981]/15 border-[#10b981] text-[#FFFFFF]' : 'bg-[#10b981]/15 border-[#10b981] text-[#111827]')
              : (isDark ? 'bg-[#ef4444]/15 border-[#ef4444] text-[#FFFFFF]' : 'bg-[#ef4444]/15 border-[#ef4444] text-[#111827]')
          }`}
        >
          <span className={`w-2 h-2 rounded-full shrink-0 ${isConnected ? 'bg-[#10b981] animate-ping' : 'bg-[#ef4444]'}`} />
          <span className="text-[11px] font-black tracking-wide uppercase truncate">
            {isConnected ? t('connected') : t('disconnected')}
          </span>
        </div>

        {/* Big Power Switch Button */}
        <button
          style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
          onClick={() => toggleService()}
          disabled={loading}
          className={`w-36 h-36 rounded-full flex items-center justify-center transition-all duration-500 cursor-pointer relative ${
            isConnected 
              ? (isDark 
                  ? 'bg-[#064e3b] border-4 border-[#10b981] shadow-[0_0_45px_rgba(16,185,129,0.5)]' 
                  : 'bg-[#DCFCE7] border-4 border-[#10b981] shadow-[0_0_35px_rgba(16,185,129,0.35)]')
              : (isDark 
                  ? 'bg-[#111620] border-4 border-[#2b3342] hover:border-[#404c60]' 
                  : 'bg-[#F3F4F6] border-4 border-[#E5E7EB] hover:border-[#D1D5DB]')
          }`}
        >
          <Power className={`w-14 h-14 transition-transform duration-300 ${
            loading ? 'animate-spin' : ''
          } ${
            isConnected 
              ? 'text-[#10b981]' 
              : (isDark ? 'text-[#FFFFFF]' : 'text-[#6B7280]')
          }`} />
        </button>

        {startFailed && !isConnected && (
          <p role="alert" className="mt-3 max-w-[260px] text-center text-[11px] font-semibold leading-snug text-[#ef4444]">
            {t('startError')}
          </p>
        )}

      </div>

      {/* Bottom Stats: Duration & Usage Count (Cards no-drag, container draggable) */}
      <div 
        style={{ WebkitAppRegion: 'drag' } as React.CSSProperties}
        className="grid grid-cols-2 gap-2.5 cursor-grab active:cursor-grabbing"
      >
        {/* Connection Duration */}
        <div 
          style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
          className={`border rounded-xl p-3 flex flex-col justify-between transition-colors duration-300 min-w-0 overflow-hidden cursor-default ${
            isDark 
              ? 'bg-[#0e121a] border-[#1f2634]' 
              : 'bg-[#F9FAFB] border-[#E5E7EB]'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className={`text-[10px] uppercase font-bold tracking-tight truncate ${
              isDark ? 'text-[#9CA3AF]' : 'text-[#6B7280]'
            }`} title={t('duration')}>
              {t('duration')}
            </span>
            {autoStopRemaining !== null && (
              <span className="text-[9px] font-mono font-bold text-amber-400 shrink-0 flex items-center space-x-1">
                <Timer className="w-2.5 h-2.5 animate-pulse" />
                <span>{formatAutoStopRemaining(autoStopRemaining)}</span>
              </span>
            )}
          </div>
          <span className={`text-lg font-mono font-black mt-1 tracking-wider truncate ${
            isDark ? 'text-[#FFFFFF]' : 'text-[#111827]'
          }`}>
            {formatDuration(durationSec)}
          </span>
        </div>

        {/* Usage Count */}
        <div 
          style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
          className={`border rounded-xl p-3 flex flex-col justify-between transition-colors duration-300 min-w-0 overflow-hidden cursor-default ${
            isDark 
              ? 'bg-[#0e121a] border-[#1f2634]' 
              : 'bg-[#F9FAFB] border-[#E5E7EB]'
          }`}
        >
          <span className={`text-[10px] uppercase font-bold tracking-tight truncate block ${
            isDark ? 'text-[#9CA3AF]' : 'text-[#6B7280]'
          }`} title={t('usageCount')}>
            {t('usageCount')}
          </span>
          <span className={`text-lg font-mono font-black mt-1 truncate ${
            isDark ? 'text-[#FFFFFF]' : 'text-[#111827]'
          }`}>
            {usageCount} {t('timesUnit')}
          </span>
        </div>
      </div>

      {/* Settings drawer */}
      <div 
        style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
        className={`absolute top-0 left-0 bottom-0 w-[260px] z-50 p-4 flex flex-col justify-between transition-transform duration-300 shadow-2xl border-r ${
          showSettings ? 'translate-x-0' : '-translate-x-full'
        } ${
          isDark 
            ? 'bg-[#0a0d14] border-[#1f2634] text-[#FFFFFF]' 
            : 'bg-[#FFFFFF] border-[#E5E7EB] text-[#111827]'
        }`}
      >
        
        <div className="space-y-4">
          {/* Drawer Top */}
          <div className="flex items-center justify-between pb-2 border-b border-inherit">
            <h2 className="font-extrabold text-xs tracking-wider uppercase">
              {t('settings')}
            </h2>

            <button 
              style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
              onClick={() => setShowSettings(false)}
              className={`p-1.5 rounded-lg transition-colors cursor-pointer border ${
                isDark 
                  ? 'hover:bg-[#1a202c] bg-[#111620] border-[#262d3a] text-[#9CA3AF] hover:text-[#FFFFFF]' 
                  : 'hover:bg-[#E5E7EB] bg-[#F3F4F6] border-[#D1D5DB] text-[#6B7280] hover:text-[#111827]'
              }`}
              title="Kapat"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Settings tabs */}
          <div className={`grid grid-cols-2 p-1 rounded-xl border ${
            isDark ? 'bg-[#111620] border-[#1f2634]' : 'bg-[#F3F4F6] border-[#E5E7EB]'
          }`}>
            <button
              onClick={() => setSettingsTab('features')}
              className={`py-1.5 px-1 rounded-lg text-[10px] font-bold transition-all flex items-center justify-center space-x-1 cursor-pointer min-w-0 overflow-hidden ${
                settingsTab === 'features'
                  ? (isDark ? 'bg-[#1f2633] text-[#FFFFFF] shadow-sm' : 'bg-[#FFFFFF] text-[#111827] shadow-sm')
                  : (isDark ? 'text-[#9CA3AF] hover:text-[#FFFFFF]' : 'text-[#6B7280] hover:text-[#111827]')
              }`}
            >
              <Sliders className="w-3 h-3 shrink-0" />
              <span className="truncate">{t('features')}</span>
            </button>

            <button
              onClick={() => setSettingsTab('lang')}
              className={`py-1.5 px-1 rounded-lg text-[10px] font-bold transition-all flex items-center justify-center space-x-1 cursor-pointer min-w-0 overflow-hidden ${
                settingsTab === 'lang'
                  ? (isDark ? 'bg-[#1f2633] text-[#FFFFFF] shadow-sm' : 'bg-[#FFFFFF] text-[#111827] shadow-sm')
                  : (isDark ? 'text-[#9CA3AF] hover:text-[#FFFFFF]' : 'text-[#6B7280] hover:text-[#111827]')
              }`}
            >
              <Globe className="w-3 h-3 shrink-0" />
              <span className="truncate">{t('language')}</span>
            </button>
          </div>

          {/* Page 1: Özellikler (Features, Theme, Auto-stop & Reset) */}
          {settingsTab === 'features' && (
            <div className="space-y-3 pt-1 max-h-[340px] overflow-y-auto pr-1">
              {/* Theme Selection */}
              <div className="space-y-1.5">
                <span className={`text-[10px] uppercase font-bold tracking-wider ${
                  isDark ? 'text-[#9CA3AF]' : 'text-[#6B7280]'
                }`}>
                  {t('theme')}
                </span>

                <div className="grid grid-cols-2 gap-2">
                  {/* Gece (Dark) */}
                  <button
                    onClick={() => handleThemeChange('dark')}
                    className={`py-2 px-2 rounded-xl border flex items-center justify-center space-x-1.5 transition-all cursor-pointer ${
                      isDark 
                        ? 'bg-[#161c28] border-[#3b82f6] text-[#FFFFFF] shadow-sm' 
                        : 'bg-[#F9FAFB] border-[#E5E7EB] text-[#6B7280] hover:bg-[#F3F4F6]'
                    }`}
                  >
                    <Moon className="w-3.5 h-3.5" />
                    <span className="text-[11px] font-bold">{t('night')}</span>
                  </button>

                  {/* Gündüz (Light) */}
                  <button
                    onClick={() => handleThemeChange('light')}
                    className={`py-2 px-2 rounded-xl border flex items-center justify-center space-x-1.5 transition-all cursor-pointer ${
                      !isDark 
                        ? 'bg-[#EFF6FF] border-[#3b82f6] text-[#1D4ED8] shadow-sm' 
                        : 'bg-[#111620] border-[#1f2634] text-[#9CA3AF] hover:bg-[#161c28]'
                    }`}
                  >
                    <Sun className="w-3.5 h-3.5" />
                    <span className="text-[11px] font-bold">{t('day')}</span>
                  </button>
                </div>
              </div>

              {/* Startup Toggle */}
              <div className="pt-2 border-t border-inherit">
                <button
                  onClick={handleAutoStartToggle}
                  className={`w-full p-2.5 rounded-xl border flex items-center justify-between transition-all cursor-pointer ${
                    isDark 
                      ? 'bg-[#111620] border-[#1f2634] hover:bg-[#161c28]' 
                      : 'bg-[#F9FAFB] border-[#E5E7EB] hover:bg-[#F3F4F6]'
                  }`}
                >
                  <span className={`text-xs font-bold ${isDark ? 'text-[#FFFFFF]' : 'text-[#111827]'}`}>
                    {t('autoStart')}
                  </span>
                  <div className={`w-9 h-5 rounded-full transition-colors relative flex items-center px-0.5 ${
                    autoStart ? 'bg-[#10b981]' : (isDark ? 'bg-[#2b3342]' : 'bg-[#D1D5DB]')
                  }`}>
                    <div className={`w-4 h-4 rounded-full bg-white shadow transition-transform ${
                      autoStart ? 'translate-x-4' : 'translate-x-0'
                    }`} />
                  </div>
                </button>
              </div>

              {/* Smart Mode Toggle */}
              <div className="pt-2 border-t border-inherit">
                <button
                  role="switch"
                  aria-checked={smartMode}
                  onClick={handleSmartModeToggle}
                  className={`w-full p-2.5 rounded-xl border flex items-center justify-between transition-all cursor-pointer text-left ${
                    isDark 
                      ? 'bg-[#111620] border-[#1f2634] hover:bg-[#161c28]' 
                      : 'bg-[#F9FAFB] border-[#E5E7EB] hover:bg-[#F3F4F6]'
                  }`}
                >
                  <span className="min-w-0 pr-2">
                    <span className={`block text-xs font-bold ${isDark ? 'text-[#FFFFFF]' : 'text-[#111827]'}`}>
                      {t('smartMode')}
                    </span>
                    <span className={`block text-[10px] leading-snug ${isDark ? 'text-[#9CA3AF]' : 'text-[#6B7280]'}`}>
                      {t('smartModeHint')}
                    </span>
                  </span>
                  <div className={`w-9 h-5 shrink-0 rounded-full transition-colors relative flex items-center px-0.5 ${
                    smartMode ? 'bg-[#10b981]' : (isDark ? 'bg-[#2b3342]' : 'bg-[#D1D5DB]')
                  }`}>
                    <div className={`w-4 h-4 rounded-full bg-white shadow transition-transform ${
                      smartMode ? 'translate-x-4' : 'translate-x-0'
                    }`} />
                  </div>
                </button>
              </div>

              {/* Auto-Stop / Sleep Timer */}
              <div className="space-y-1.5 pt-2 border-t border-inherit">
                <div className="flex items-center justify-between">
                  <div className="flex items-center space-x-1.5 min-w-0">
                    <span className={`text-[10px] uppercase font-bold tracking-wider truncate ${
                      isDark ? 'text-[#9CA3AF]' : 'text-[#6B7280]'
                    }`}>
                      {t('autoStop')}
                    </span>
                    {autoStopRemaining !== null && (
                      <span className="text-[9px] font-mono font-bold text-amber-400 shrink-0 flex items-center space-x-1">
                        <Timer className="w-2.5 h-2.5 animate-pulse" />
                        <span>{formatAutoStopRemaining(autoStopRemaining)}</span>
                      </span>
                    )}
                  </div>

                  {/* Sağda yazma yeri */}
                  <input
                    type="text"
                    inputMode="numeric"
                    pattern="[0-9]*"
                    value={autoStopVal}
                    onChange={(e) => handleAutoStopTimeChange(e.target.value, autoStopUnit)}
                    placeholder="0"
                    className={`w-16 py-1 px-2 text-center text-xs font-bold rounded-lg border outline-none transition-all ${
                      isDark 
                        ? 'bg-[#111620] border-[#1f2634] text-white focus:border-[#10b981] placeholder-zinc-600' 
                        : 'bg-[#F9FAFB] border-[#E5E7EB] text-black focus:border-[#10b981] placeholder-zinc-400'
                    }`}
                  />
                </div>

                {/* Alttada açılan pencere (dropdown: saniye, dakika, saat, gün) */}
                <div className="relative">
                  <select
                    value={autoStopUnit}
                    onChange={(e) => handleAutoStopTimeChange(autoStopVal, e.target.value as any)}
                    className={`w-full py-2 px-3 pr-8 rounded-xl border text-xs font-bold transition-all cursor-pointer appearance-none outline-none ${
                      isDark 
                        ? 'bg-[#111620] border-[#1f2634] text-white hover:border-[#2b3548] focus:border-[#10b981]' 
                        : 'bg-[#F9FAFB] border-[#E5E7EB] text-[#111827] hover:border-[#D1D5DB] focus:border-[#10b981]'
                    }`}
                  >
                    <option value="sec" className={isDark ? 'bg-[#111620] text-white' : 'bg-white text-black'}>{t('unitSecFull')}</option>
                    <option value="min" className={isDark ? 'bg-[#111620] text-white' : 'bg-white text-black'}>{t('unitMinFull')}</option>
                    <option value="hour" className={isDark ? 'bg-[#111620] text-white' : 'bg-white text-black'}>{t('unitHourFull')}</option>
                    <option value="day" className={isDark ? 'bg-[#111620] text-white' : 'bg-white text-black'}>{t('unitDayFull')}</option>
                  </select>
                  <div className="absolute right-3 top-1/2 -translate-y-1/2 pointer-events-none text-zinc-400 text-[10px]">
                    ▼
                  </div>
                </div>

                {/* Başlat Butonu (Ana Menüye Atar & Bağlantıyı/Geri Sayımı Başlatır) */}
                <button
                  type="button"
                  onClick={handleStartTimerAndGoHome}
                  className="w-full mt-2 py-2 px-3 rounded-xl bg-[#10b981] hover:bg-[#059669] active:scale-[0.98] text-white text-xs font-black flex items-center justify-center space-x-2 transition-all shadow-md shadow-[#10b981]/25 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 fill-current" />
                  <span className="tracking-wider uppercase">{t('startTimer')}</span>
                </button>
              </div>
            </div>
          )}

          {/* Page 2: Dil (Language with Country Flags) */}
          {settingsTab === 'lang' && (
            <div className="space-y-1.5 pt-1">
              <span className={`text-[10px] uppercase font-bold tracking-wider ${
                isDark ? 'text-[#9CA3AF]' : 'text-[#6B7280]'
              }`}>
                {t('language')}
              </span>

              <div className="space-y-1 max-h-[260px] overflow-y-auto pr-1">
                {languages.map((l) => (
                  <button
                    key={l.code}
                    onClick={() => handleLangChange(l.code)}
                    className={`w-full py-2 px-3 rounded-lg border text-left text-xs font-bold transition-all cursor-pointer flex items-center justify-between ${
                      lang === l.code
                        ? (isDark 
                            ? 'bg-[#161c28] border-[#3b82f6] text-[#FFFFFF]' 
                            : 'bg-[#EFF6FF] border-[#3b82f6] text-[#1D4ED8]')
                        : (isDark 
                            ? 'bg-[#111620] border-[#1f2634] text-[#9CA3AF] hover:text-[#FFFFFF]' 
                            : 'bg-[#F9FAFB] border-[#E5E7EB] text-[#6B7280] hover:text-[#111827]')
                    }`}
                  >
                    <div className="flex items-center space-x-2.5">
                      <l.Flag className="w-5 h-3.5 rounded-xs" />
                      <span>{l.label}</span>
                    </div>
                    {lang === l.code && (
                      <span className="w-2 h-2 rounded-full bg-[#3b82f6]" />
                    )}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Drawer Bottom */}
        <div />

      </div>

      {/* Backdrop overlay when settings drawer is open */}
      {showSettings && (
        <div 
          style={{ WebkitAppRegion: 'no-drag' } as React.CSSProperties}
          onClick={() => setShowSettings(false)}
          className="absolute inset-0 bg-black/60 z-40 backdrop-blur-xs transition-opacity cursor-pointer"
        />
      )}

    </div>
  );
}