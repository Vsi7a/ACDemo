package com.vsi7a.acdemo;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Process;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

public class MainActivity extends Activity {
    private TextView status, game, overlay;
    private Button[] buttons = new Button[5];
    private final Handler h = new Handler();
    private boolean booted, gameStarted, dialogShown;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        buildUi();
        // libGame first, then libAntiCheat. each reports a missing library on its own.
        if (!AcBridge.loaded) {
            fatal("AC not loaded.\n\nE-501");
            return;
        }
        if (!Game.loaded) {
            fatal("Game library missing.");
            return;
        }
        status.setText("checking device...");
        AcRunner.start(getApplicationContext(), new AcRunner.Callback() {
            public void onBoot(int code) {
                if (code != 0) {
                    fatal(AcBridge.nMessage());
                    return;
                }
                booted = true;
                status.setText("anti-cheat: ok");
                int g = Game.init();
                if (g != 0) fatal(Game.fatalMsg());
                else gameStarted = true;
                for (Button x : buttons) x.setEnabled(true);
            }
        });
        h.postDelayed(tick, 400);
    }

    private final Runnable tick = new Runnable() {
        public void run() {
            if (!dialogShown) {
                if (AcBridge.loaded) {
                    int c = AcBridge.nPoll();
                    if (c != 0) {
                        fatal(AcBridge.nMessage());
                        return;
                    }
                    overlay.setText(AcBridge.nDebug());
                }
                if (gameStarted) {
                    if (Game.fatal() != 0) {
                        // AC's own message when it has one, else the game's
                        String m = AcBridge.nMessage();
                        fatal(m != null && m.length() > 0 ? m : Game.fatalMsg());
                        return;
                    }
                    game.setText(Game.state());
                }
            }
            h.postDelayed(this, 400);
        }
    };

    private void act(int id) {
        if (!booted || dialogShown) return;
        Game.action(id);
    }

    /** blocking dialog, one button. the native side kills the process a few seconds later if this is patched out. */
    private void fatal(String msg) {
        if (dialogShown) return;
        dialogShown = true;
        for (Button x : buttons) if (x != null) x.setEnabled(false);
        // test build: put the AC findings (and the measured apk cert while learning) into the dialog too
        if (AcBridge.loaded) {
            String dbg = AcBridge.nDebug();
            if (dbg != null && dbg.length() > 0) msg = msg + "\n\n" + dbg;
        }
        new AlertDialog.Builder(this).setTitle("Anti-cheat").setMessage(msg).setCancelable(false)
                .setPositiveButton("Exit", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) {
                        finishAffinity();
                        Process.killProcess(Process.myPid());
                    }
                }).show();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 24, 24, 24);
        TextView title = new TextView(this);
        title.setText("acdemo - cheat target");
        title.setTextSize(20);
        root.addView(title);
        status = new TextView(this);
        root.addView(status);
        game = new TextView(this);
        game.setTextSize(16);
        game.setTypeface(Typeface.MONOSPACE);
        game.setPadding(0, 24, 0, 24);
        root.addView(game);
        String[] names = {"Shoot", "Reload", "Collect", "Upgrade", "Submit score"};
        for (int i = 0; i < 5; i++) {
            final int id = i + 1;
            Button bt = new Button(this);
            bt.setText(names[i]);
            bt.setEnabled(false);
            bt.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) {
                    act(id);
                }
            });
            buttons[i] = bt;
            root.addView(bt);
        }
        overlay = new TextView(this);
        overlay.setTypeface(Typeface.MONOSPACE);
        overlay.setTextSize(11);
        overlay.setTextIsSelectable(true);  // long-press to copy the cert hash
        overlay.setPadding(0, 24, 0, 0);
        root.addView(overlay);
        ScrollView sv = new ScrollView(this);
        sv.addView(root);
        setContentView(sv);
    }
}
