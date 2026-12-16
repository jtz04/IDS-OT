PROGRAM TankControl
  VAR
    EmergencyStop AT %IX0.0 : BOOL;
    Pump1_Out     AT %QX0.0 : BOOL;  (* Saida Bomba 1 (Encher) *)
    Pump2_Out     AT %QX0.1 : BOOL;  (* Saida Bomba 2 (Esvaziar) *)
    Cmd_Pump1     AT %QX0.2 : BOOL;  (* Botao FUXA: Liga B1 *)
    Cmd_Pump2     AT %QX0.3 : BOOL;  (* Botao FUXA: Liga B2 *)
    WaterLevel    AT %IW0   : INT;   (* Nivel (0 - 1000) *)
  END_VAR

  IF NOT EmergencyStop THEN
    
    (* LOGICA BOMBA 1 *)
    IF WaterLevel >= 1000 THEN
      Cmd_Pump1 := FALSE;
      Pump1_Out := FALSE;
    ELSE
      Pump1_Out := Cmd_Pump1;
    END_IF;

    (* LOGICA BOMBA 2 *)
    IF WaterLevel <= 0 THEN
      Cmd_Pump2 := FALSE;
      Pump2_Out := FALSE;
    ELSE
      Pump2_Out := Cmd_Pump2;
    END_IF;

    (* SUBIDA E QUEDA GRADUAL (10 unidades a cada 50ms = 5 segundos de 0 a 1000) *)
    IF Pump1_Out AND NOT Pump2_Out THEN
      IF WaterLevel < 1000 THEN
        WaterLevel := WaterLevel + 10;
      END_IF;
    ELSIF Pump2_Out AND NOT Pump1_Out THEN
      IF WaterLevel > 0 THEN
        WaterLevel := WaterLevel - 10;
      END_IF;
    END_IF;

  ELSE
    Cmd_Pump1 := FALSE;
    Cmd_Pump2 := FALSE;
    Pump1_Out := FALSE;
    Pump2_Out := FALSE;
  END_IF;
END_PROGRAM

CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK task0(INTERVAL := t#50ms, PRIORITY := 0);
    PROGRAM instance0 WITH task0 : TankControl;
  END_RESOURCE
END_CONFIGURATION