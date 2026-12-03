import React, { createContext, useContext, useState, useEffect } from 'react';

const ResearchModeContext = createContext();

export const RESEARCH_MODES = {
  GUIDED: 'guided',
  STANDARD: 'standard',
  ADVANCED: 'advanced',
};

export function ResearchModeProvider({ children }) {
  const [researchMode, setResearchModeState] = useState(() => {
    return localStorage.getItem('proofhuntx_research_mode') || localStorage.getItem('proofhunt_research_mode') || RESEARCH_MODES.GUIDED;
  });

  useEffect(() => {
    localStorage.setItem('proofhuntx_research_mode', researchMode);
    localStorage.setItem('proofhunt_research_mode', researchMode);
  }, [researchMode]);

  const setResearchMode = (mode) => {
    if (Object.values(RESEARCH_MODES).includes(mode)) {
      setResearchModeState(mode);
    }
  };

  const isGuided = researchMode === RESEARCH_MODES.GUIDED;
  const isStandard = researchMode === RESEARCH_MODES.STANDARD;
  const isAdvanced = researchMode === RESEARCH_MODES.ADVANCED;

  return (
    <ResearchModeContext.Provider
      value={{
        researchMode,
        setResearchMode,
        isGuided,
        isStandard,
        isAdvanced,
        modes: RESEARCH_MODES,
      }}
    >
      {children}
    </ResearchModeContext.Provider>
  );
}

export const useResearchMode = () => {
  const context = useContext(ResearchModeContext);
  if (!context) {
    throw new Error('useResearchMode must be used within a ResearchModeProvider');
  }
  return context;
};
