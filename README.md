# Cache de symboles Brave — mod « Brave - Remove Context Menu Items »

Ce dépôt évite à votre PC de télécharger `chrome.dll.pdb` (les symboles de
débogage de Brave, **plusieurs Go**). Un workflow GitHub fait ce
téléchargement **sur les serveurs de GitHub**, en extrait uniquement les
~16 adresses dont le mod Windhawk a besoin, et les publie dans `cache/`
(un fichier d'environ 1 Ko par version de Brave).

## Mise en place (une seule fois)

1. Créez un dépôt **public** sur GitHub (ex. `brave-symbol-cache`) et
   envoyez-y le contenu de ce dossier en gardant l'arborescence :
   `.github/workflows/update-cache.yml`, `scripts/update_cache.py`,
   `symbols.txt`, `cache/.gitkeep`, `README.md`.
   *(Public est nécessaire : Windhawk lit les fichiers sans authentification.
   Ils ne contiennent que des adresses de fonctions, rien de personnel.)*
2. Onglet **Actions** → activez les workflows si GitHub le demande →
   **Brave symbol cache** → **Run workflow**. La première exécution prend
   ~10 à 20 min (les 3 dernières versions stables de Brave). Ensuite, il
   tourne tout seul toutes les 6 heures.
3. Dans Windhawk, réglages du mod → **URL du cache de symboles** :
   ```
   https://raw.githubusercontent.com/<votre-pseudo>/<dépôt>/main/cache
   ```
   (remplacez `main` si votre branche a un autre nom).
4. Redémarrez Brave.
5. Supprimez le gros fichier déjà téléchargé :
   `C:\ProgramData\Windhawk\Engine\Symbols\chrome.dll.pdb`
   (Windhawk portable : dossier `Symbols` dans les données de l'application).

## Fonctionnement

`scripts/update_cache.py` (bibliothèque standard Python uniquement) :
1. liste les versions stables de Brave (`brave/brave-browser`, sans les
   bêtas ni les nightlies) ;
2. pour chaque nouvelle version : télécharge `brave-<tag>-win32-x64.zip`,
   en extrait `chrome.dll` et lit son identifiant PDB (GUID + âge) ;
3. télécharge `chrome.dll.pdb` depuis `brave-symbols.s3.brave.com` ;
4. lit les symboles publics listés dans `symbols.txt` ;
5. écrit `cache/pdb_<GUID><âge>.txt` au format du cache Windhawk, puis
   supprime les gros fichiers du serveur.

`cache/index.json` garde la correspondance version → identifiant, pour ne
jamais traiter deux fois la même version.

## À savoir

- Après une mise à jour de Brave, le mod reste inactif tant que le workflow
  n'a pas publié la nouvelle version (6 h au plus, ou lancez-le à la main),
  puis jusqu'au redémarrage de Brave. Après un échec, Windhawk attend jusqu'à
  4 h avant de réessayer au démarrage : pour forcer un nouvel essai tout de
  suite, désactivez puis réactivez le mod dans Windhawk.
- Si vous modifiez la liste des fonctions du mod, mettez `symbols.txt` à
  jour de la même façon.
- GitHub désactive les workflows planifiés après 60 jours sans activité dans
  le dépôt. Les commits du cache (un par version de Brave) le maintiennent
  normalement actif ; sinon, réactivez-le depuis l'onglet Actions.
