from inspector import inspect_system
from logger_util import log



def verify_remediation(old_state):

    log("Verification Started")


    print("\nRunning verification scan...")


    new_state = inspect_system()



    changes = {}



    for key in old_state:


        if old_state[key] != new_state[key]:


            changes[key] = {

                "before": old_state[key],

                "after": new_state[key]

            }



    if changes:


        print("\nVerification Successful\n")


        for item, values in changes.items():


            print("Component:", item)

            print(
                "Before:",
                values["before"]
            )


            print(
                "After:",
                values["after"]
            )


            print("----------------------")



        log(
            "Verification Completed Successfully"
        )


        return True



    else:


        print(
            "\nNo changes detected."
        )


        print(
            "System state remains unchanged."
        )


        log(
            "Verification Completed - No Changes"
        )


        return False