// Files and Darwin notifications shared by the programs in this folder.
#ifndef CU_STATE_DIR
#define CU_STATE_DIR "/var/mobile/Library/ipadcc-cu"   // mobile, 0700
#endif
#define CU_REC_NOTE "dev.kemik.ipadcc.rec"           // state = pid of the running recorder
#define CU_CONTROL_NOTE "dev.kemik.ipadcc.control"   // state = pid of the session that controls the screen
#define CU_JOIN_NOTE "dev.kemik.ipadcc.join"         // a Claude Code session began, or the button must be restarted
#define CU_PREFS_NOTE "dev.kemik.ipadcc.prefs"
#define CU_BUTTON_LOCK CU_STATE_DIR "/button.lock"     // held by the button, with its pid in it
#define CU_BUTTON_STATE CU_STATE_DIR "/button.state"   // one line from the keeper: visible | hidden WHY | ...
#define CU_BUTTON_ENV CU_STATE_DIR "/button.env"       // where the newest session has its tmux and its settings
#define CU_SERVER_NOTE "dev.kemik.ipadcc.server"       // the two files below changed
#define CU_SERVER_CONF CU_STATE_DIR "/server.conf"     // addresses of the server, one a line, and "name NAME"
#define CU_SERVER_TEXT CU_STATE_DIR "/server.text"
#define CU_SERVER_STATE CU_STATE_DIR "/server.state"
#define CU_SERVER_LOCK CU_STATE_DIR "/server.lock"   // held while the keeper runs, with its pid in it
#define CU_SERVER_LOG CU_STATE_DIR "/server.log"
