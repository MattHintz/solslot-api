"""Validate the one independently observed checkout decision. This module owns no credential or remote operation."""
import re
SELECTION_FILE = '/run/solslot-independent-card/selected.json'
DECISION = 'AE-SOLSLOT-EASTMORELAND-INDEPENDENT-CARD-20261203-R1'
SCHEDULE = 'tonight'
ALTERNATE = '0x9a108446460a447bc84d62fd2c36d51ef2ddc6922a9dc62fa654d2c8a1b361c5'
ZERO_FIELDS = ('checkoutSessions','paidIntents','nativeReservations','nativeSubmissions','validator0Authorizations','validator1Authorizations','senderDispatches')
def accepted(record, release, purchase):
    if not isinstance(record,dict):return False
    choice=record.get('selectionEvidence')
    if (not isinstance(choice,dict) or choice.get('decision')!=DECISION or choice.get('schedule')!=SCHEDULE
        or choice.get('activeScopes')!=[release] or choice.get('purchase')!=purchase
        or not re.fullmatch(r'[0-9a-f]{64}',str(choice.get('proofSha256','')))):return False
    if SCHEDULE=='tomorrow':
        prior=choice.get('tonightUse')
        if (not isinstance(prior,dict) or prior.get('release')!=ALTERNATE or prior.get('observedAll') is not True
            or any(type(prior.get(k)) is not int or prior[k]!=0 for k in ZERO_FIELDS)):return False
    return True
