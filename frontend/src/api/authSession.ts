export interface SessionProfile {
  userId?: string | null;
  email?: string | null;
  fullName?: string | null;
  role: string;
}

type SessionListener = () => void;

let accessToken: string | null = null;
let sessionProfile: SessionProfile | null = null;
const listeners = new Set<SessionListener>();

const notifyListeners = () => {
  for (const listener of listeners) {
    listener();
  }
};

export const setAccessToken = (token: string | null): void => {
  accessToken = token;
  if (!token) {
    sessionProfile = null;
  }
  notifyListeners();
};

export const clearAccessToken = (): void => {
  accessToken = null;
  sessionProfile = null;
  notifyListeners();
};

export const getAccessToken = (): string | null => accessToken;

export const setAuthSessionProfile = (profile: SessionProfile | null): void => {
  sessionProfile = profile;
  notifyListeners();
};

export const getAuthSessionProfile = (): SessionProfile | null => sessionProfile;

export const subscribeAuthSession = (listener: SessionListener): (() => void) => {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
};
