import React, { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Languages, Radar, ShieldAlert, Volume2, X } from 'lucide-react';
import { Button, Card, CardContent, CardFooter, CardHeader, CardTitle } from '../common';
import { useTranslation } from '../../i18n/I18nContext';
import { LANGUAGE_OPTIONS, SupportedLanguage } from '../../i18n/types';

export const ONBOARDING_STORAGE_KEY = 'scamshield_onboarding_done';

export interface OnboardingModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export const OnboardingModal: React.FC<OnboardingModalProps> = ({ isOpen, onClose }) => {
  const { language, setLanguage, t } = useTranslation();
  const [stepIndex, setStepIndex] = useState(0);

  useEffect(() => {
    if (isOpen) {
      setStepIndex(0);
    }
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const steps = [
    {
      icon: Languages,
      title: t('onboarding.step1Title'),
      body: t('onboarding.step1Body'),
      showLangPicker: true,
    },
    {
      icon: Radar,
      title: t('onboarding.step2Title'),
      body: t('onboarding.step2Body'),
      showLangPicker: false,
    },
    {
      icon: Volume2,
      title: t('onboarding.step3Title'),
      body: t('onboarding.step3Body'),
      showLangPicker: false,
    },
    {
      icon: ShieldAlert,
      title: t('onboarding.step4Title'),
      body: t('onboarding.step4Body'),
      showLangPicker: false,
    },
  ];

  const current = steps[stepIndex]!;
  const Icon = current.icon;
  const isLast = stepIndex === steps.length - 1;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-4 bg-black/70 backdrop-blur-sm overflow-y-auto"
    >
      <Card
        variant="default"
        className="w-full max-w-md border-border-default shadow-elevated my-auto"
      >
        <CardHeader>
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-lg bg-brand/15 border border-brand/30 text-brand shrink-0">
                <Icon className="w-5 h-5" aria-hidden="true" />
              </div>
              <div>
                <p className="text-[11px] font-mono text-brand uppercase tracking-wider">
                  {t('onboarding.stepOf', { current: stepIndex + 1, total: steps.length })}
                </p>
                <CardTitle id="onboarding-dialog-title" className="text-base">
                  {t('onboarding.title')}
                </CardTitle>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label={t('onboarding.skip')}
              className="p-2 rounded-lg text-content-muted hover:text-content-primary hover:bg-surface-elevated min-w-[40px] min-h-[40px] flex items-center justify-center"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          <div className="flex gap-1.5" aria-hidden="true">
            {steps.map((_, idx) => (
              <div
                key={idx}
                className={`h-1.5 flex-1 rounded-full transition-colors ${
                  idx <= stepIndex ? 'bg-brand' : 'bg-surface-elevated'
                }`}
              />
            ))}
          </div>

          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-content-primary">{current.title}</h3>
            <p className="text-xs sm:text-sm text-content-secondary leading-relaxed">
              {current.body}
            </p>
          </div>

          {current.showLangPicker && (
            <div className="grid grid-cols-3 gap-2 pt-1">
              {LANGUAGE_OPTIONS.map((opt) => {
                const active = language === opt.code;
                return (
                  <button
                    key={opt.code}
                    type="button"
                    onClick={() => setLanguage(opt.code as SupportedLanguage)}
                    className={`px-2 py-2.5 rounded-lg border text-xs font-medium transition-colors min-h-[44px] ${
                      active
                        ? 'bg-brand/15 border-brand text-brand font-semibold'
                        : 'bg-surface-subtle border-border-default text-content-secondary hover:text-content-primary'
                    }`}
                  >
                    {opt.nativeLabel}
                  </button>
                );
              })}
            </div>
          )}
        </CardContent>

        <CardFooter className="flex items-center justify-between gap-2 pt-2">
          <Button variant="ghost" size="sm" onClick={onClose}>
            {t('onboarding.skip')}
          </Button>

          <div className="flex items-center gap-2">
            {stepIndex > 0 && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => setStepIndex((i) => Math.max(0, i - 1))}
                leftIcon={<ChevronLeft className="w-4 h-4" />}
              >
                {t('onboarding.prev')}
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                if (isLast) {
                  onClose();
                } else {
                  setStepIndex((i) => Math.min(steps.length - 1, i + 1));
                }
              }}
              rightIcon={!isLast ? <ChevronRight className="w-4 h-4" /> : undefined}
            >
              {isLast ? t('onboarding.finish') : t('onboarding.next')}
            </Button>
          </div>
        </CardFooter>
      </Card>
    </div>
  );
};
