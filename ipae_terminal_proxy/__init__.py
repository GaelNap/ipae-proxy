"""
ipae_terminal_proxy — banc de test / proxy pour eSIM IoT (IPAe).

Deux processus cooperent :
  - modem  : simule un terminal (ME) face a une eUICC via PC/SC (CAT/USAT + BIP + TAC) ;
  - proxy  : DNS synthetique + relais TLS brut vers les serveurs eIM.

Point d'entree : ``ipae_terminal_proxy.cli:main`` (sous-commandes run / modem / proxy).
"""

__version__ = "0.1.0"
