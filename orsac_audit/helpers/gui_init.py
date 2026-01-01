def init_session_state(st):
    keys={"user":None,"role":None,"loaded_run":None,"governance":None,"findings":[]}
    for k,v in keys.items():
        if k not in st.session_state:
            st.session_state[k]=v
