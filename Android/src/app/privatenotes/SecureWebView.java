package app.privatenotes;

import android.content.Context;
import android.view.ViewStructure;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.webkit.WebView;

/** WebView that asks the keyboard not to learn or remember anything typed into it, and gives the assistant, autofill and content capture nothing. */
public final class SecureWebView extends WebView {
    public SecureWebView(Context context) {
        super(context);
    }

    @Override
    public InputConnection onCreateInputConnection(EditorInfo outAttrs) {
        InputConnection ic = super.onCreateInputConnection(outAttrs);
        if (outAttrs != null) {
            outAttrs.imeOptions |= EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING;
        }
        return ic;
    }

    // Nothing for the assistant, autofill or content capture (system intelligence) to read: they'd otherwise get the page's text.
    @Override public void onProvideVirtualStructure(ViewStructure structure) { }
    @Override public void onProvideAutofillVirtualStructure(ViewStructure structure, int flags) { }
    @Override public void onProvideContentCaptureStructure(ViewStructure structure, int flags) { }
}
